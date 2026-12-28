#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 1: Multi-target inspection, target routing, Clean-Room vs Authorized-Deep policy
//! enforcement, HAR/OpenAPI/JS route synthesis, and auth lifecycle inference.

pub mod cdp;
pub mod desktop;
pub mod fuse;
pub mod graphql;
pub mod html_forms;
pub mod ipc_pipes;
pub mod js_ast;
pub mod js_shapes;
pub mod mobile;
pub mod taint;
pub mod web_frontend;

pub use cdp::{
    HydrationExtraction, SsrPageExtraction, extract_html_document_payload, extract_json_api_payload,
    extract_next_data_value, extract_ssr_page_json, extract_web_hydration,
    infer_listing_detail_template, listing_urls_from_payload, normalize_listing_json,
};
pub use desktop::{
    AsarReport, MacosAppReport, NativeBinaryReport, PersistedFormatReport,
    detect_native_binary_format, inspect_appimage_bytes, inspect_deb_bytes, inspect_dmg_bytes,
    inspect_electron_asar_bytes, inspect_jvm_archive_bytes, inspect_macos_app_dir,
    inspect_macos_app_zip_bytes, inspect_macos_pkg_bytes, inspect_native_binary_bytes,
    inspect_persisted_format_bytes, inspect_rpm_bytes, inspect_tar_gz_bytes, introspect_live_dbus,
    synthesize_from_appimage_bytes, synthesize_from_dbus_xml, synthesize_from_deb_bytes,
    synthesize_from_dmg_bytes, synthesize_from_jvm_archive_bytes, synthesize_from_macos_app_dir,
    synthesize_from_macos_pkg_bytes, synthesize_from_native_binary_bytes,
    synthesize_from_rpm_bytes, synthesize_from_sdef_xml, synthesize_from_tar_gz_bytes,
};
pub use fuse::{FusionConflict, FusionResult, fuse_specs};
pub use graphql::{parse_apq_manifest, synthesize_from_graphql_sdl};
pub use html_forms::{
    extract_git_clone_urls, extract_html_csrf_signals, extract_html_forms, extract_openapi_document_urls, extract_ssh_remotes,
    looks_like_openapi_document,
};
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
    AuthFlow, EndpointSpec, ParamLocation, ParamSpec, PolicyMode, TargetKind, TargetSpec,
    TransportProtocol, WireBody, WireExchange,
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
    } else if lower.ends_with(".deb") {
        (TargetKind::Desktop, "deb-package")
    } else if lower.ends_with(".rpm") {
        (TargetKind::Desktop, "rpm-package")
    } else if lower.ends_with(".appimage") {
        (TargetKind::Desktop, "appimage-package")
    } else if lower.ends_with(".dmg") {
        (TargetKind::Desktop, "dmg-package")
    } else if lower.ends_with(".pkg") {
        (TargetKind::Desktop, "macos-pkg")
    } else if lower.ends_with(".zip")
        || lower.ends_with(".vsix")
        || lower.ends_with(".whl")
        || lower.ends_with(".nupkg")
    {
        (TargetKind::Desktop, "macos-app-zip")
    } else if lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".crate")
        || lower.ends_with(".gem")
        || lower.ends_with(".tar.xz")
        || lower.ends_with(".txz")
        || lower.ends_with(".tar.zst")
        || lower.ends_with(".tzst")
        || lower.ends_with(".tar.bz2")
        || lower.ends_with(".tbz2")
    {
        (TargetKind::Desktop, "tar-gz-archive")
    } else if lower.ends_with(".jar") || lower.ends_with(".war") {
        (TargetKind::Desktop, "jvm-archive")
    } else if lower.ends_with(".sdef") {
        (TargetKind::Desktop, "sdef-xml")
    } else if lower.ends_with(".wsdl") {
        (TargetKind::Spec, "wsdl-soap")
    } else if lower.ends_with(".xml") {
        (TargetKind::Desktop, "dbus-xml")
    } else if lower.ends_with(".graphql") || lower.ends_with(".gql") {
        (TargetKind::Spec, "graphql-sdl")
    } else if lower.ends_with(".proto") {
        (TargetKind::Spec, "grpc-proto")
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
            | "deb-package"
            | "rpm-package"
            | "appimage-package"
            | "dmg-package"
            | "macos-pkg"
            | "macos-app-zip"
            | "tar-gz-archive"
            | "jvm-archive"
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

const MAX_INSPECT_BINARY_BYTES: usize = 512 * 1024 * 1024;
const MAX_INSPECT_TEXT_BYTES: usize = 64 * 1024 * 1024;

#[cfg(target_os = "linux")]
const UNIX_INSPECT_OPEN_FLAGS: i32 = 0o0004000 | 0o2000000; // O_NONBLOCK | O_CLOEXEC

#[cfg(target_os = "macos")]
const UNIX_INSPECT_OPEN_FLAGS: i32 = 0x0004 | 0x1000000; // O_NONBLOCK | O_CLOEXEC

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const UNIX_INSPECT_OPEN_FLAGS: i32 = 0;

/// Safely reads a user-supplied regular file up to `max_bytes`, rejecting FIFOs/devices/dirs
/// without hanging via `O_NONBLOCK | O_CLOEXEC` and `fstat` (`file_type().is_file()`).
fn read_inspect_bytes(path: &Path, max_bytes: usize) -> Result<Vec<u8>, ToolError> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if UNIX_INSPECT_OPEN_FLAGS != 0 {
            opts.custom_flags(UNIX_INSPECT_OPEN_FLAGS);
        }
    }
    let file = opts.open(path).map_err(|e| {
        let kind = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Usage
        };
        ToolError::new(kind, format!("cannot read target '{}': {e}", path.display()))
    })?;
    let meta = file.metadata().map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("cannot stat target '{}': {e}", path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "refused to inspect non-regular file (FIFO/directory/device/socket) '{}'",
                path.display()
            ),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "target '{}' ({} bytes) exceeds maximum allowed size of {max_bytes} bytes",
                path.display(),
                meta.len()
            ),
        ));
    }
    let cap = usize::try_from(meta.len()).unwrap_or(max_bytes).min(max_bytes);
    let mut buf = Vec::with_capacity(cap);
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("cannot read target '{}': {e}", path.display()),
        )
    })?;
    if buf.len() > max_bytes {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "target '{}' grew beyond maximum allowed size of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

fn read_inspect_text(path: &Path) -> Result<String, ToolError> {
    let bytes = read_inspect_bytes(path, MAX_INSPECT_TEXT_BYTES)?;
    String::from_utf8(bytes).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("target '{}' is not valid UTF-8: {e}", path.display()),
        )
    })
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
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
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
        "ios-bundle" if path.is_dir() && (path.join("Contents/Info.plist").exists() || path.join("Contents/MacOS").exists()) => {
            let report = inspect_macos_app_dir(path, policy)?;
            let origins = extract_origins_from_urls(&report.api_routes);
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: TargetKind::Desktop,
                format: "macos-app-dir".to_string(),
                policy_used: policy,
                discovered_origins: origins,
                discovered_endpoints: report.sdef_commands.len()
                    + report.ipc_channels.len()
                    + report.api_routes.len(),
                auth_detected: report.auth_detected,
                evidence_count: report.entries_count,
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_macos_app_runtime".to_string(),
                    kind: "desktop_runtime_schema".to_string(),
                    question: "Static macOS .app directory inspection discovered bundle metadata and routes without live runtime schemas.".to_string(),
                    suggested_action: "Verify commands and payload contracts against an authorized macOS installation or HAR capture.".to_string(),
                    resolved: false,
                }],
            });
        }
        "ios-bundle" => {
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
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
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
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
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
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
                auth_detected: report.auth_detected,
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
        "tar-gz-archive" => {
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
            let report = inspect_tar_gz_bytes(&path_str, &bytes, policy)?;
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
                auth_detected: report.auth_detected,
                evidence_count: report.entries_count,
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_tar_gz_runtime".to_string(),
                    kind: "desktop_runtime_schema".to_string(),
                    question: "Static .tar.gz archive inspection discovered embedded payloads and routes without live wire responses.".to_string(),
                    suggested_action: "Record an authorized HAR or proxy capture to verify auth and schemas.".to_string(),
                    resolved: false,
                }],
            });
        }
        "jvm-archive" => {
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
            let report = inspect_jvm_archive_bytes(&path_str, &bytes, policy)?;
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: report.origins,
                discovered_endpoints: report.endpoints.len(),
                auth_detected: report.auth_detected,
                evidence_count: report.endpoints.len(),
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_jvm_archive_wire_capture".to_string(),
                    kind: "runtime_wire_capture".to_string(),
                    question: "Static JVM archive inspection discovered candidate endpoints from .class constant pools without live wire responses.".to_string(),
                    suggested_action: "Record an authorized HAR or proxy capture to verify auth and schemas.".to_string(),
                    resolved: false,
                }],
            });
        }
        "deb-package" => {
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
            let report = inspect_deb_bytes(&path_str, &bytes, policy)?;
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: report.origins,
                discovered_endpoints: report.endpoints.len(),
                auth_detected: report.auth_detected,
                evidence_count: report.endpoints.len(),
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_deb_package_wire_capture".to_string(),
                    kind: "runtime_wire_capture".to_string(),
                    question: "Static .deb package inspection discovered candidate endpoints without live wire responses.".to_string(),
                    suggested_action: "Record an authorized HAR or proxy capture to verify auth and schemas.".to_string(),
                    resolved: false,
                }],
            });
        }
        "rpm-package" => {
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
            let report = inspect_rpm_bytes(&path_str, &bytes, policy)?;
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: report.origins,
                discovered_endpoints: report.endpoints.len(),
                auth_detected: report.auth_detected,
                evidence_count: report.endpoints.len(),
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_rpm_package_wire_capture".to_string(),
                    kind: "runtime_wire_capture".to_string(),
                    question: "Static .rpm package inspection discovered candidate endpoints without live wire responses.".to_string(),
                    suggested_action: "Record an authorized HAR or proxy capture to verify auth and schemas.".to_string(),
                    resolved: false,
                }],
            });
        }
        "macos-pkg" => {
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
            let report = inspect_macos_pkg_bytes(&path_str, &bytes, policy)?;
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: report.origins,
                discovered_endpoints: report.endpoints.len(),
                auth_detected: report.auth_detected,
                evidence_count: report.endpoints.len(),
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_macos_pkg_wire_capture".to_string(),
                    kind: "runtime_wire_capture".to_string(),
                    question: "Static macOS .pkg installer inspection discovered candidate endpoints without live wire responses.".to_string(),
                    suggested_action: "Record an authorized HAR or proxy capture to verify auth and schemas.".to_string(),
                    resolved: false,
                }],
            });
        }
        "appimage-package" => {
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
            let report = inspect_appimage_bytes(&path_str, &bytes, policy)?;
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: report.origins,
                discovered_endpoints: report.endpoints.len(),
                auth_detected: report.auth_detected,
                evidence_count: report.endpoints.len(),
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_appimage_package_wire_capture".to_string(),
                    kind: "runtime_wire_capture".to_string(),
                    question: "Static .AppImage inspection discovered candidate endpoints without live wire responses.".to_string(),
                    suggested_action: "Record an authorized HAR or proxy capture to verify auth and schemas.".to_string(),
                    resolved: false,
                }],
            });
        }
        "dmg-package" => {
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
            let report = inspect_dmg_bytes(&path_str, &bytes, policy)?;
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
                auth_detected: report.auth_detected,
                evidence_count: report.entries_count,
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_dmg_package_runtime".to_string(),
                    kind: "desktop_runtime_schema".to_string(),
                    question: "Static .dmg inspection discovered bundle metadata and routes without live runtime schemas.".to_string(),
                    suggested_action: "Verify commands and payload contracts against an authorized macOS installation or HAR capture.".to_string(),
                    resolved: false,
                }],
            });
        }
        "local-path" if path.is_dir() && (path.join("Contents/Info.plist").exists() || path.join("Contents/MacOS").exists()) => {
            enforce_policy("macos-app-zip", policy)?;
            let report = inspect_macos_app_dir(path, policy)?;
            let origins = extract_origins_from_urls(&report.api_routes);
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: TargetKind::Desktop,
                format: "macos-app-dir".to_string(),
                policy_used: policy,
                discovered_origins: origins,
                discovered_endpoints: report.sdef_commands.len()
                    + report.ipc_channels.len()
                    + report.api_routes.len(),
                auth_detected: report.auth_detected,
                evidence_count: report.entries_count,
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_macos_app_runtime".to_string(),
                    kind: "desktop_runtime_schema".to_string(),
                    question: "Static macOS .app directory inspection discovered bundle metadata and routes without live runtime schemas.".to_string(),
                    suggested_action: "Verify commands and payload contracts against an authorized macOS installation or HAR capture.".to_string(),
                    resolved: false,
                }],
            });
        }
        "local-path" => {
            let bytes = read_inspect_bytes(path, MAX_INSPECT_BINARY_BYTES)?;
            if is_appimage_magic(&bytes) {
                enforce_policy("appimage-package", policy)?;
                let report = inspect_appimage_bytes(&path_str, &bytes, policy)?;
                return Ok(InspectionSummary {
                    input: path_str,
                    detected_kind: kind,
                    format: "appimage-package".to_string(),
                    policy_used: policy,
                    discovered_origins: report.origins,
                    discovered_endpoints: report.endpoints.len(),
                    auth_detected: report.auth_detected,
                    evidence_count: report.endpoints.len(),
                    residual_unknowns: vec![ResidualUnknown {
                        id: "unk_appimage_package_wire_capture".to_string(),
                        kind: "runtime_wire_capture".to_string(),
                        question: "Static .AppImage inspection discovered candidate endpoints without live wire responses.".to_string(),
                        suggested_action: "Record an authorized HAR or proxy capture to verify auth and schemas.".to_string(),
                        resolved: false,
                    }],
                });
            }
            if is_dmg_magic(&bytes) {
                enforce_policy("dmg-package", policy)?;
                let report = inspect_dmg_bytes(&path_str, &bytes, policy)?;
                let origins = extract_origins_from_urls(&report.api_routes);
                return Ok(InspectionSummary {
                    input: path_str,
                    detected_kind: kind,
                    format: "dmg-package".to_string(),
                    policy_used: policy,
                    discovered_origins: origins,
                    discovered_endpoints: report.sdef_commands.len()
                        + report.ipc_channels.len()
                        + report.api_routes.len(),
                    auth_detected: report.auth_detected,
                    evidence_count: report.entries_count,
                    residual_unknowns: vec![ResidualUnknown {
                        id: "unk_dmg_package_runtime".to_string(),
                        kind: "desktop_runtime_schema".to_string(),
                        question: "Static .dmg inspection discovered bundle metadata and routes without live runtime schemas.".to_string(),
                        suggested_action: "Verify commands and payload contracts against an authorized macOS installation or HAR capture.".to_string(),
                        resolved: false,
                    }],
                });
            }
            if is_deb_magic(&bytes) {
                enforce_policy("deb-package", policy)?;
                let report = inspect_deb_bytes(&path_str, &bytes, policy)?;
                return Ok(InspectionSummary {
                    input: path_str,
                    detected_kind: kind,
                    format: "deb-package".to_string(),
                    policy_used: policy,
                    discovered_origins: report.origins,
                    discovered_endpoints: report.endpoints.len(),
                    auth_detected: report.auth_detected,
                    evidence_count: report.endpoints.len(),
                    residual_unknowns: vec![ResidualUnknown {
                        id: "unk_deb_package_wire_capture".to_string(),
                        kind: "runtime_wire_capture".to_string(),
                        question: "Static .deb package inspection discovered candidate endpoints without live wire responses.".to_string(),
                        suggested_action: "Record an authorized HAR or proxy capture to verify auth and schemas.".to_string(),
                        resolved: false,
                    }],
                });
            }
            if is_rpm_magic(&bytes) {
                enforce_policy("rpm-package", policy)?;
                let report = inspect_rpm_bytes(&path_str, &bytes, policy)?;
                return Ok(InspectionSummary {
                    input: path_str,
                    detected_kind: kind,
                    format: "rpm-package".to_string(),
                    policy_used: policy,
                    discovered_origins: report.origins,
                    discovered_endpoints: report.endpoints.len(),
                    auth_detected: report.auth_detected,
                    evidence_count: report.endpoints.len(),
                    residual_unknowns: vec![ResidualUnknown {
                        id: "unk_rpm_package_wire_capture".to_string(),
                        kind: "runtime_wire_capture".to_string(),
                        question: "Static .rpm package inspection discovered candidate endpoints without live wire responses.".to_string(),
                        suggested_action: "Record an authorized HAR or proxy capture to verify auth and schemas.".to_string(),
                        resolved: false,
                    }],
                });
            }
            let scan_bytes = match desktop::maybe_decompress_single_stream(&path_str, &bytes)? {
                Some(decompressed) => decompressed,
                None => bytes,
            };
            if detect_native_binary_format(&scan_bytes).is_some() {
                enforce_policy("native-binary", policy)?;
                let report = inspect_native_binary_bytes(&path_str, &scan_bytes, policy)?;
                return Ok(InspectionSummary {
                    input: path_str,
                    detected_kind: kind,
                    format: format!("native-{}", report.format),
                    policy_used: policy,
                    discovered_origins: report.origins,
                    discovered_endpoints: report.endpoints.len(),
                    auth_detected: report.auth_detected,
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
                format!("unsupported inspection format '{format}'; provide a HAR 1.2, OpenAPI/AsyncAPI JSON/YAML, WSDL/SOAP XML, GraphQL SDL/Introspection, Postman v2.1, gRPC .proto, D-Bus XML, .sdef, JS, APK, IPA, ASAR, .deb, .rpm, .AppImage, .dmg, macOS .app/.zip, .tar.gz, .jar, or native ELF/PE/Mach-O binary"),
            ));
        }
        _ => {}
    }

    let raw = read_inspect_text(path)?;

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
            let detected_fmt = parse_spec_document(&raw).ok().map_or("openapi-3", |v| {
                if is_asyncapi_spec(&v) {
                    "asyncapi"
                } else if is_graphql_introspection(&v) {
                    "graphql-introspection"
                } else if is_postman_collection(&v) {
                    "postman-v2.1"
                } else if v
                    .get("swagger")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| s.starts_with("2."))
                {
                    "swagger-2"
                } else {
                    "openapi-3"
                }
            });
            let bundle = if detected_fmt == "asyncapi" {
                synthesize_from_asyncapi("preview", &path_str, &raw, policy)?
            } else {
                synthesize_from_openapi("preview", &path_str, &raw, policy)?
            };
            Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: detected_fmt.to_string(),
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
            let ssr = extract_ssr_page_json(&raw);
            let evidence_count = extraction.api_routes.len()
                + extraction.json_ld_types.len()
                + usize::from(extraction.next_build_id.is_some())
                + usize::from(ssr.is_some());
            Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: Vec::new(),
                discovered_endpoints: extraction.api_routes.len() + usize::from(ssr.is_some()),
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
        "grpc-proto" => {
            let bundle = synthesize_from_proto("preview", &path_str, &raw, policy)?;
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
        "wsdl-soap" => {
            let bundle = synthesize_from_wsdl("preview", &path_str, &raw, policy)?;
            Ok(InspectionSummary {
                input: path_str,
                detected_kind: TargetKind::Spec,
                format: "wsdl-soap".to_string(),
                policy_used: policy,
                discovered_origins: vec![bundle.target.base_url],
                discovered_endpoints: bundle.target.endpoints.len(),
                auth_detected: bundle.target.auth,
                evidence_count: bundle.ledger.len(),
                residual_unknowns: bundle.target.unknowns,
            })
        }
        "dbus-xml" => {
            if is_wsdl_document(&raw) {
                let bundle = synthesize_from_wsdl("preview", &path_str, &raw, policy)?;
                return Ok(InspectionSummary {
                    input: path_str,
                    detected_kind: TargetKind::Spec,
                    format: "wsdl-soap".to_string(),
                    policy_used: policy,
                    discovered_origins: vec![bundle.target.base_url],
                    discovered_endpoints: bundle.target.endpoints.len(),
                    auth_detected: bundle.target.auth,
                    evidence_count: bundle.ledger.len(),
                    residual_unknowns: bundle.target.unknowns,
                });
            }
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
            format!("unsupported inspection format '{format}'; provide a HAR 1.2, OpenAPI/AsyncAPI JSON/YAML, WSDL/SOAP XML, GraphQL SDL, D-Bus XML, .sdef, JS, APK, IPA, ASAR, .deb, .rpm, .AppImage, or .dmg file"),
        )),
    }
}

/// Detects AppImage Type 2 binary magic: ELF header (`\x7fELF`) plus SquashFS (`hsqs`) superblock.
pub fn is_appimage_magic(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"\x7fELF") {
        return false;
    }
    let scan_len = bytes.len().min(4 * 1024 * 1024);
    bytes
        .get(..scan_len)
        .is_some_and(|slice| slice.windows(4).any(|w| w == b"hsqs"))
}

/// Detects Apple UDIF `.dmg` trailer magic (`koly` at the start of the final 512-byte trailer).
pub fn is_dmg_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 512 && bytes.get(bytes.len() - 512..bytes.len() - 508) == Some(b"koly")
}

/// Detects Debian `.deb` archive magic (`!<arch>\n` followed by `debian-binary`).
pub fn is_deb_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"!<arch>\n") && bytes.get(8..21) == Some(b"debian-binary")
}

/// Detects RPM package lead magic (`\xed\xab\xee\xdb`).
pub fn is_rpm_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\xed\xab\xee\xdb")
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
    let challenge_only = exchanges.iter().all(exchange_is_bot_challenge);
    exchanges.retain(|ex| !exchange_is_bot_challenge(ex));
    if exchanges.is_empty() {
        if challenge_only {
            return Err(ToolError::new(
                ErrorKind::BotChallengeRequired,
                "HAR capture contains only bot-challenge or access-restricted responses",
            )
            .with_hint(
                "cli-anything never bypasses CAPTCHAs or anti-bot checks; capture reachable first-party HTML/API traffic from an authorized session, or supply an official API spec",
            ));
        }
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

    let mut listing_urls = Vec::new();
    for ex in &exchanges {
        if let Some(payload) = response_json_value(ex) {
            listing_urls.extend(listing_urls_from_payload(&payload));
        }
    }
    if let Some(template) = infer_listing_detail_template(&listing_urls)
        && !endpoints.iter().any(|e| e.path_template == template)
    {
        let command_path = derive_command_path("GET", &template);
        let mut params = Vec::new();
        for seg in template.split('/') {
            if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                params.push(ParamSpec {
                    default: None,
                    name: inner.to_string(),
                    cli_flag: inner.to_string(),
                    location: ParamLocation::Path,
                    param_type: "string".to_string(),
                    required: true,
                    description: Some(format!("Listing {inner} as an id, path, or absolute URL")),
                });
            }
        }
        endpoints.push(EndpointSpec {
            command_path: command_path.clone(),
            description: format!("{} {}", describe_verb(&command_path), template),
            method: "GET".to_string(),
            path_template: template,
            effects: Effects::ReadOnly,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            destructive: false,
            idempotency_header: None,
            static_headers: Vec::new(),
            params,
            output_fields: Vec::new(),
            media_type: None,
            evidence_ids: Vec::new(),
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
            auth_alternatives: Vec::new(),
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: exchanges,
        ledger,
    })
}

/// Synthesizes a [`TargetSpec`] from an OpenAPI 3.x / Swagger 2.0 (JSON or YAML),
/// AsyncAPI 2.x/3.0, GraphQL Introspection JSON, or Postman Collection v2.1 JSON specification (`CleanRoom`).
pub fn synthesize_from_openapi(
    cli_name: &str,
    source_name: &str,
    spec_json: &str,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    synthesize_from_openapi_with_origin(cli_name, source_name, spec_json, policy, None)
}

/// Like [`synthesize_from_openapi`], using `fetch_origin` as `base_url` when the document
/// declares no `servers`/`host` (typical of specs fetched from a live site).
pub fn synthesize_from_openapi_with_origin(
    cli_name: &str,
    source_name: &str,
    spec_json: &str,
    policy: PolicyMode,
    fetch_origin: Option<&str>,
) -> Result<SynthesisBundle, ToolError> {
    let val = parse_spec_document(spec_json)?;

    // Detect AsyncAPI, GraphQL Introspection JSON, and Postman Collection v2.1 before OpenAPI.
    if is_asyncapi_spec(&val) {
        return synthesize_from_asyncapi_value(cli_name, source_name, &val, policy);
    }
    if is_graphql_introspection(&val) {
        return synthesize_from_graphql_introspection_value(cli_name, source_name, &val, policy);
    }
    if is_postman_collection(&val) {
        return Ok(synthesize_from_postman_value(cli_name, source_name, &val, policy));
    }

    let paths = val.get("paths").and_then(serde_json::Value::as_object);
    let webhooks = val.get("webhooks").and_then(serde_json::Value::as_object);
    if paths.is_none() && webhooks.is_none() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "OpenAPI document missing 'paths' (and 'webhooks') object",
        ));
    }

    let (mut base_url, mut has_explicit_server) = resolve_openapi_base_url(&val);
    if !has_explicit_server
        && let Some(origin) = fetch_origin
            .map(str::trim)
            .filter(|o| o.starts_with("https://") || o.starts_with("http://"))
    {
        base_url = origin.trim_end_matches('/').to_string();
        has_explicit_server = true;
    }

    let title = val
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or(cli_name);

    let (mut auth, mut auth_alternatives) = infer_openapi_auth_flows(&val, cli_name, &base_url);
    if matches!(auth, AuthFlow::None)
        && let Some(login) = infer_openapi_password_login(&val)
    {
        auth = login;
    } else if let Some(login) = infer_openapi_password_login(&val)
        && !matches!(auth, AuthFlow::PasswordLogin { .. })
        && !auth_alternatives
            .iter()
            .any(|a| matches!(a, AuthFlow::PasswordLogin { .. }))
    {
        auth_alternatives.push(login);
    }

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();
    let mut unknowns = Vec::new();

    if !has_explicit_server {
        unknowns.push(ResidualUnknown {
            id: "unk_openapi_base_url".to_string(),
            kind: "base_url".to_string(),
            question: "OpenAPI specification declares no server URL (`servers` is missing or empty); defaulted to https://api.example.com.".to_string(),
            suggested_action: format!(
                "Set {}_BASE_URL at runtime or add a `servers` entry to the OpenAPI spec.",
                posix_env_prefix(cli_name)
            ),
            resolved: false,
        });
    }

    let mut ingest_path_item = |path_tpl: String, item: &serde_json::Value, locator_prefix: &str| {
        let Some(methods) = resolve_openapi_ref(&val, item).as_object() else {
            return;
        };
        let path_params = methods
            .get("parameters")
            .and_then(serde_json::Value::as_array);
        for (method_raw, op) in methods {
            let method = method_raw.to_ascii_uppercase();
            if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
                continue;
            }
            let command_path = derive_command_path(&method, &path_tpl);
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
                .map_or_else(|| format!("{method} {path_tpl}"), ToString::to_string);
            let effects = match method.as_str() {
                "GET" => Effects::ReadOnly,
                "PUT" | "DELETE" => Effects::Idempotent,
                _ => Effects::NonIdempotent,
            };
            let (params, mut media_type) = extract_openapi_params(&val, &path_tpl, path_params, op);
            let is_sse = openapi_has_sse_response(&val, op);
            let output_kind = if is_sse {
                if media_type.is_none() {
                    media_type = Some("text/event-stream".to_string());
                }
                OutputKind::Stream
            } else {
                OutputKind::Data
            };
            let rec = EvidenceRecord::new(
                SourceKind::OpenApi,
                format!("{source_name}#/{locator_prefix}/{path_tpl}/{method_raw}"),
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
                output_kind,
                cardinality: if is_sse { None } else { Some(Cardinality::Single) },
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
    };

    if let Some(paths_map) = paths {
        for (path_tpl, item) in paths_map {
            ingest_path_item(path_tpl.clone(), item, "paths");
        }
    }
    if let Some(webhooks_map) = webhooks {
        for (webhook_name, item) in webhooks_map {
            let trimmed = webhook_name.trim_start_matches('/');
            let webhook_path = format!("/webhooks/{trimmed}");
            ingest_path_item(webhook_path, item, "webhooks");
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
            auth_alternatives,
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
}

/// Pure-Rust static JS/TS route scanner extracting candidate `fetch`/`axios`/`ky`/API paths,
/// JS template literals with `${expr}` interpolation, and tRPC router procedure calls via `oxc_parser` AST
static JS_ROUTE_QUOTED_RE: std::sync::LazyLock<Option<Regex>> =
    std::sync::LazyLock::new(|| Regex::new(r#"["'](/(?:api|v[0-9]+)/[A-Za-z0-9_./{}:-]+)["']"#).ok());
static JS_ROUTE_TEMPLATE_RE: std::sync::LazyLock<Option<Regex>> =
    std::sync::LazyLock::new(|| Regex::new(r#"`(/(?:api|v[0-9]+)/[^`\r\n]+)`"#).ok());
static JS_ROUTE_TRPC_RE: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
    Regex::new(
        r"\btrpc\.([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)\.(?:query|mutate|useQuery|useMutation|subscribe)\b",
    )
    .ok()
});

/// Regex-only route extraction for non-JS payloads (HTML, `__NEXT_DATA__` JSON, RSC chunks)
/// where running `oxc_parser` would only fail twice.
pub(crate) fn extract_js_routes_regex_only(source: &str) -> Vec<String> {
    let mut routes = BTreeSet::new();
    collect_js_routes_regex(source, &mut routes);
    routes.into_iter().collect()
}

fn collect_js_routes_regex(source: &str, routes: &mut BTreeSet<String>) {
    let bytes = source.as_bytes();
    let has_api_or_v = memchr::memmem::find(bytes, b"/api/").is_some()
        || memchr::memmem::find(bytes, b"/v").is_some();

    // 1. Standard single- and double-quoted API paths.
    if has_api_or_v
        && let Some(re) = JS_ROUTE_QUOTED_RE.as_ref()
    {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                routes.insert(m.as_str().to_string());
            }
        }
    }

    // 2. JS template literals (e.g. `/api/v1/users/${userId}/posts` -> `/api/v1/users/{userId}/posts`).
    if has_api_or_v
        && memchr::memchr(b'`', bytes).is_some()
        && let Some(re) = JS_ROUTE_TEMPLATE_RE.as_ref()
    {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1)
                && let Some(normalized) = normalize_js_template_route(m.as_str())
            {
                routes.insert(normalized);
            }
        }
    }

    // 3. tRPC-style router procedures (e.g. `trpc.todos.list.query` -> `/trpc/todos.list`).
    if memchr::memmem::find(bytes, b"trpc.").is_some()
        && let Some(re) = JS_ROUTE_TRPC_RE.as_ref()
    {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                routes.insert(format!("/trpc/{}", m.as_str()));
            }
        }
    }
}

/// plus regex fallback for partial snippets.
pub fn extract_js_routes(source: &str) -> Vec<String> {
    let mut routes = BTreeSet::new();

    // 0. Real oxc_parser AST extraction across JS/TS/JSX/TSX call sites.
    if let Ok(ast_endpoints) = extract_js_ast_endpoints(source, "bundle.tsx") {
        for ep in ast_endpoints {
            routes.insert(ep.path);
        }
    }

    collect_js_routes_regex(source, &mut routes);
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

pub(crate) fn posix_env_prefix(cli_name: &str) -> String {
    let mut out = String::new();
    for ch in cli_name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "CLI".to_string()
    } else if trimmed.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        format!("CLI_{trimmed}")
    } else {
        trimmed
    }
}

fn infer_auth_flow(exchanges: &[WireExchange], cli_name: &str) -> AuthFlow {
    let env_prefix = posix_env_prefix(cli_name);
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
    let path = url::Url::parse(raw_url).map_or_else(
        |_| raw_url.split('?').next().unwrap_or("/").to_string(),
        |u| u.path().to_string(),
    );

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
        .map_or_else(|| "root".to_string(), |s| sanitize_command_segment(s));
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

fn resolve_openapi_base_url(val: &serde_json::Value) -> (String, bool) {
    // 1. OpenAPI 3.x `servers` array (preferring https:// over http://; expanding server variables).
    if let Some(servers) = val.get("servers").and_then(serde_json::Value::as_array) {
        let mut first_https: Option<String> = None;
        let mut first_http: Option<String> = None;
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
            let lower = expanded.to_ascii_lowercase();
            if lower.starts_with("https://") {
                let trimmed = expanded.trim_end_matches('/');
                if !trimmed.is_empty() && first_https.is_none() {
                    first_https = Some(trimmed.to_string());
                }
            } else if lower.starts_with("http://") {
                let trimmed = expanded.trim_end_matches('/');
                if !trimmed.is_empty() && first_http.is_none() {
                    first_http = Some(trimmed.to_string());
                }
            } else if first_relative.is_none() {
                first_relative = Some(expanded);
            }
        }
        if let Some(url) = first_https.or(first_http) {
            return (url, true);
        }
        if let Some(rel) = first_relative {
            let rel_path = rel.trim_end_matches('/');
            if rel_path.is_empty() {
                return ("https://api.example.com".to_string(), false);
            }
            if rel_path.starts_with('/') {
                return (format!("https://api.example.com{rel_path}"), true);
            }
            return (format!("https://api.example.com/{rel_path}"), true);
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
            .map_or("https", |arr| {
                let strs: Vec<&str> = arr
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect();
                if strs.iter().any(|s| s.eq_ignore_ascii_case("https")) {
                    "https"
                } else {
                    strs.first().copied().unwrap_or("https")
                }
            });
        let base_path = val
            .get("basePath")
            .and_then(serde_json::Value::as_str)
            .map_or("", str::trim);
        let clean_path = base_path.trim_end_matches('/');
        if clean_path.is_empty() {
            return (format!("{scheme}://{host}"), true);
        }
        if clean_path.starts_with('/') {
            return (format!("{scheme}://{host}{clean_path}"), true);
        }
        return (format!("{scheme}://{host}/{clean_path}"), true);
    }

    ("https://api.example.com".to_string(), false)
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
    let array_suffix = name.ends_with("[]");
    let name = name.strip_suffix("[]").unwrap_or(name);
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
        out = "--param".to_string();
    }
    if array_suffix {
        out.push_str("-list");
    }
    out
}

fn map_json_schema_type_str(t: &str) -> Option<String> {
    match t {
        "integer" => Some("integer".to_string()),
        "number" => Some("number".to_string()),
        "boolean" => Some("boolean".to_string()),
        "array" => Some("array".to_string()),
        "object" => Some("object".to_string()),
        "string" => Some("string".to_string()),
        _ => None,
    }
}

fn openapi_schema_type(root: &serde_json::Value, schema: Option<&serde_json::Value>) -> String {
    let Some(s) = schema.map(|v| resolve_openapi_ref(root, v)) else {
        return "string".to_string();
    };
    if let Some(type_val) = s.get("type") {
        match type_val {
            serde_json::Value::String(t) => {
                if let Some(mapped) = map_json_schema_type_str(t.as_str()) {
                    return mapped;
                }
            }
            serde_json::Value::Array(arr) => {
                for entry in arr {
                    if let Some(t) = entry.as_str()
                        && t != "null"
                        && let Some(mapped) = map_json_schema_type_str(t)
                    {
                        return mapped;
                    }
                }
            }
            _ => {}
        }
    }
    // OpenAPI 3.1 / JSON Schema 2020-12 nullable composition via `anyOf` or `oneOf`.
    for key in ["anyOf", "oneOf"] {
        if let Some(variants) = s.get(key).and_then(serde_json::Value::as_array) {
            for variant in variants {
                let resolved = resolve_openapi_ref(root, variant);
                if resolved.get("type").and_then(serde_json::Value::as_str) == Some("null") {
                    continue;
                }
                if resolved.get("type").is_some() {
                    return openapi_schema_type(root, Some(resolved));
                }
            }
        }
    }
    "string".to_string()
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
                default: None,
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
            default: None,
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
                    default: None,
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
                let mut param_type = openapi_schema_type(root, param.get("schema").or(Some(*param)));
                if location == ParamLocation::Query
                    && (param_type == "array" || name.ends_with("[]"))
                {
                    param_type = "string[]".to_string();
                }
                let description = param
                    .get("description")
                    .and_then(serde_json::Value::as_str)
                    .map(ToString::to_string);
                params.push(ParamSpec {
                    default: None,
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
                    default: None,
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
                            default: None,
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
        .map_or_else(|_| trimmed.to_string(), |u| u.to_string())
}

fn openapi_has_sse_response(root: &serde_json::Value, op: &serde_json::Value) -> bool {
    let Some(responses) = op.get("responses").and_then(serde_json::Value::as_object) else {
        return false;
    };
    for (status, raw_resp) in responses {
        if !(status.starts_with('2') || status == "default") {
            continue;
        }
        let resp = resolve_openapi_ref(root, raw_resp);
        if let Some(content) = resp.get("content").and_then(serde_json::Value::as_object)
            && content
                .keys()
                .any(|k| k.to_ascii_lowercase().starts_with("text/event-stream"))
        {
            return true;
        }
    }
    false
}

fn is_aws_sigv4_scheme(scheme: &serde_json::Value) -> bool {
    scheme
        .get("x-amazon-apigateway-authtype")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|v| {
            let lower = v.trim().to_ascii_lowercase();
            lower == "awssigv4" || lower.contains("sigv4")
        })
}

fn openapi_scheme_priority(root: &serde_json::Value, raw_scheme: &serde_json::Value) -> u8 {
    let scheme = resolve_openapi_ref(root, raw_scheme);
    if is_aws_sigv4_scheme(scheme) {
        return 1;
    }
    match scheme
        .get("type")
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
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
        Some("oauth2" | "openidconnect" | "mutualtls" | "mutual_tls") => 1,
        Some("basic") => 2,
        Some("apikey") => 3,
        _ => 4,
    }
}

fn parse_security_scheme_entry(
    root: &serde_json::Value,
    key: &str,
    raw_scheme: &serde_json::Value,
    env_prefix: &str,
    base_url: &str,
    existing_flows: &[AuthFlow],
) -> Option<AuthFlow> {
    let scheme = resolve_openapi_ref(root, raw_scheme);
    if is_aws_sigv4_scheme(scheme) {
        return Some(AuthFlow::HmacSigning {
            algorithm: "AWS4-HMAC-SHA256".to_string(),
            signed_headers: vec![
                "host".to_string(),
                "x-amz-date".to_string(),
                "x-amz-security-token".to_string(),
            ],
        });
    }
    let kind = scheme.get("type").and_then(serde_json::Value::as_str)?;
    match kind.to_ascii_lowercase().as_str() {
        "mutualtls" | "mutual_tls" | "x509" => Some(AuthFlow::MutualTls {
            cert_env_var: format!("{env_prefix}_TLS_CERT"),
            key_env_var: format!("{env_prefix}_TLS_KEY"),
        }),
        "openidconnect" => {
            let oidc_url = resolve_oauth_url(
                base_url,
                scheme
                    .get("openIdConnectUrl")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
            );
            Some(AuthFlow::OAuth2Pkce {
                authorize_url: oidc_url.clone(),
                token_url: oidc_url,
                scopes: vec!["openid".to_string()],
            })
        }
        "http" => {
            let http_scheme = scheme
                .get("scheme")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if http_scheme == "bearer" {
                return Some(AuthFlow::BearerToken {
                    env_var: format!("{env_prefix}_TOKEN"),
                    refresh_url: None,
                });
            }
            if http_scheme == "basic" {
                return Some(AuthFlow::BasicAuth {
                    env_var: format!("{env_prefix}_BASIC_AUTH"),
                });
            }
            None
        }
        "basic" | "userpassword" | "plain" | "scramsha256" | "scramsha512" | "gssapi" => {
            Some(AuthFlow::BasicAuth {
                env_var: format!("{env_prefix}_BASIC_AUTH"),
            })
        }
        "symmetricencryption" | "asymmetricencryption" => Some(AuthFlow::BearerToken {
            env_var: format!("{env_prefix}_TOKEN"),
            refresh_url: None,
        }),
        "apikey" | "httpapikey" => {
            let placement = match scheme.get("in").and_then(serde_json::Value::as_str) {
                Some("query") => ParamLocation::Query,
                Some("cookie") => ParamLocation::Cookie,
                _ => ParamLocation::Header,
            };
            let name = scheme
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("X-API-Key")
                .to_string();
            // Skip duplicate ApiKey schemes targeting the exact same wire location & name.
            if existing_flows.iter().any(|f| {
                matches!(
                    f,
                    AuthFlow::ApiKey { placement: p, name: n, .. }
                        if *p == placement && n.eq_ignore_ascii_case(&name)
                )
            }) {
                return None;
            }
            let default_env = format!("{env_prefix}_API_KEY");
            let env_var_taken = existing_flows.iter().any(|f| {
                matches!(f, AuthFlow::ApiKey { env_var, .. } if env_var == &default_env)
            });
            let env_var = if env_var_taken {
                let key_suffix = posix_env_prefix(key);
                if key_suffix.is_empty() || key_suffix == env_prefix {
                    format!("{env_prefix}_API_KEY_{}", existing_flows.len() + 1)
                } else {
                    format!("{env_prefix}_{key_suffix}_API_KEY")
                }
            } else {
                default_env
            };
            Some(AuthFlow::ApiKey {
                placement,
                name,
                env_var,
            })
        }
        "oauth2" => {
            // OpenAPI 3.x / AsyncAPI `flows` object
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
                        .or_else(|| auth_code.get("availableScopes"))
                        .and_then(serde_json::Value::as_object)
                        .map(|m| m.keys().cloned().collect())
                        .unwrap_or_default();
                    return Some(AuthFlow::OAuth2Pkce {
                        authorize_url,
                        token_url,
                        scopes,
                    });
                }
                if let Some(device) = flows
                    .get("deviceCode")
                    .or_else(|| flows.get("deviceAuthorization"))
                    .and_then(serde_json::Value::as_object)
                {
                    let device_code_url = resolve_oauth_url(
                        base_url,
                        device
                            .get("deviceAuthorizationUrl")
                            .or_else(|| device.get("deviceCodeUrl"))
                            .or_else(|| device.get("authorizationUrl"))
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or(""),
                    );
                    let token_url = resolve_oauth_url(
                        base_url,
                        device
                            .get("tokenUrl")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or(""),
                    );
                    let scopes = device
                        .get("scopes")
                        .or_else(|| device.get("availableScopes"))
                        .and_then(serde_json::Value::as_object)
                        .map(|m| m.keys().cloned().collect())
                        .unwrap_or_default();
                    return Some(AuthFlow::OAuth2DeviceCode {
                        device_code_url,
                        token_url,
                        scopes,
                    });
                }
                if let Some(client_creds) = flows
                    .get("clientCredentials")
                    .and_then(serde_json::Value::as_object)
                {
                    let token_url = resolve_oauth_url(
                        base_url,
                        client_creds
                            .get("tokenUrl")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or(""),
                    );
                    let scopes: Vec<String> = client_creds
                        .get("scopes")
                        .or_else(|| client_creds.get("availableScopes"))
                        .and_then(serde_json::Value::as_object)
                        .map(|m| m.keys().cloned().collect())
                        .unwrap_or_default();
                    return Some(AuthFlow::OAuth2Pkce {
                        authorize_url: String::new(),
                        token_url,
                        scopes,
                    });
                }
                let refresh_url = flows
                    .values()
                    .find_map(|f| f.get("tokenUrl").and_then(serde_json::Value::as_str))
                    .map(|u| resolve_oauth_url(base_url, u))
                    .filter(|u| !u.is_empty());
                return Some(AuthFlow::BearerToken {
                    env_var: format!("{env_prefix}_TOKEN"),
                    refresh_url,
                });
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
            let scopes: Vec<String> = scheme
                .get("scopes")
                .and_then(serde_json::Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            if (flow == "accessCode" || flow == "application")
                && (!authorize_url.is_empty() || !token_url.is_empty())
            {
                return Some(AuthFlow::OAuth2Pkce {
                    authorize_url,
                    token_url,
                    scopes,
                });
            }
            let refresh_url = if token_url.is_empty() {
                None
            } else {
                Some(token_url)
            };
            Some(AuthFlow::BearerToken {
                env_var: format!("{env_prefix}_TOKEN"),
                refresh_url,
            })
        }
        _ => None,
    }
}

fn infer_openapi_password_login(root: &serde_json::Value) -> Option<AuthFlow> {
    let paths = root.get("paths").and_then(serde_json::Value::as_object)?;
    for (path, item) in paths {
        let lower = path.to_ascii_lowercase();
        let is_login = lower.split('/').any(|s| {
            matches!(
                s,
                "login" | "signin" | "sign-in" | "log-in" | "authenticate" | "session" | "sessions"
            )
        });
        if !is_login
            || lower.contains("signup")
            || lower.contains("register")
            || lower.contains("sso")
        {
            continue;
        }
        let item = resolve_openapi_ref(root, item);
        let Some(op) = item.get("post") else {
            continue;
        };
        let (params, media_type) = extract_openapi_params(root, path, None, op);
        let body: Vec<&ParamSpec> = params
            .iter()
            .filter(|p| p.location == ParamLocation::Body)
            .collect();
        let password = body.iter().find(|p| {
            crate::js_shapes::is_password_name(&p.name)
                && !p.name.to_ascii_lowercase().contains("confirm")
        })?;
        let username = body.iter().find(|p| {
            matches!(
                p.name.to_ascii_lowercase().as_str(),
                "username"
                    | "user_name"
                    | "email"
                    | "login"
                    | "user"
                    | "identifier"
                    | "emailorusername"
            )
        })?;
        let mut static_fields = Vec::new();
        for param in &body {
            if param.name == username.name || param.name == password.name {
                continue;
            }
            if let Some(default) = &param.default {
                static_fields.push((param.name.clone(), default.clone()));
            } else if param.name.eq_ignore_ascii_case("next") {
                static_fields.push((param.name.clone(), serde_json::json!("/")));
            }
        }
        let form_urlencoded = media_type
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("application/x-www-form-urlencoded"));
        return Some(AuthFlow::PasswordLogin {
            login_path: path.clone(),
            username_field: username.name.clone(),
            password_field: password.name.clone(),
            password_md5: false,
            static_fields,
            bearer: false,
            form_urlencoded,
        });
    }
    None
}

fn infer_openapi_auth_flows(
    root: &serde_json::Value,
    cli_name: &str,
    base_url: &str,
) -> (AuthFlow, Vec<AuthFlow>) {
    let Some(schemes) = root
        .get("components")
        .and_then(|c| c.get("securitySchemes"))
        .and_then(serde_json::Value::as_object)
        .or_else(|| {
            root.get("securityDefinitions")
                .and_then(serde_json::Value::as_object)
        })
    else {
        return (AuthFlow::None, Vec::new());
    };

    let env_prefix = posix_env_prefix(cli_name);
    // Prefer schemes referenced first in top-level `security` array; then fall back to
    // remaining defined schemes ordered by scheme priority (`bearer` > `oauth2`/`oidc`/`mtls`/`sigv4` > `basic` > `apiKey`)
    // rather than arbitrary lexicographical key order.
    let mut ordered_keys: Vec<&str> = Vec::new();
    if let Some(sec_arr) = root.get("security").and_then(serde_json::Value::as_array) {
        for req in sec_arr {
            if let Some(obj) = req.as_object() {
                let mut req_keys: Vec<&str> = obj.keys().map(String::as_str).collect();
                req_keys.sort_by(|a, b| {
                    let pa = schemes
                        .get(*a)
                        .map_or(5, |s| openapi_scheme_priority(root, s));
                    let pb = schemes
                        .get(*b)
                        .map_or(5, |s| openapi_scheme_priority(root, s));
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
            .map_or(5, |s| openapi_scheme_priority(root, s));
        let pb = schemes
            .get(*b)
            .map_or(5, |s| openapi_scheme_priority(root, s));
        pa.cmp(&pb).then_with(|| a.cmp(b))
    });
    ordered_keys.extend(fallback_keys);

    let mut discovered: Vec<AuthFlow> = Vec::new();
    for key in ordered_keys {
        let Some(raw_scheme) = schemes.get(key) else {
            continue;
        };
        if let Some(flow) =
            parse_security_scheme_entry(root, key, raw_scheme, &env_prefix, base_url, &discovered)
            && !matches!(flow, AuthFlow::None)
            && !discovered.contains(&flow)
        {
            discovered.push(flow);
        }
    }

    let mut iter = discovered.into_iter();
    match iter.next() {
        Some(primary) => (primary, iter.collect()),
        None => (AuthFlow::None, Vec::new()),
    }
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
        if let Some(value) = response_json_value(ex) {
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
                    || obj.get("listings").is_some_and(serde_json::Value::is_array)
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
                    default: None,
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
                        default: None,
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
                        default: None,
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
                    default: None,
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
        if let Some(value) = response_json_value(ex) {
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

fn response_json_value(ex: &WireExchange) -> Option<std::borrow::Cow<'_, serde_json::Value>> {
    match &ex.response.body {
        WireBody::Json { value, .. } => Some(std::borrow::Cow::Owned(normalize_listing_json(
            value.clone(),
        ))),
        WireBody::Text { text, .. } => extract_ssr_page_json(text)
            .map(|extracted| std::borrow::Cow::Owned(extracted.payload))
            .or_else(|| {
                extract_json_api_payload(text)
                    .map(|extracted| std::borrow::Cow::Owned(extracted.payload))
            }),
        _ => None,
    }
}

fn exchange_is_bot_challenge(ex: &WireExchange) -> bool {
    let text = match &ex.response.body {
        WireBody::Text { text, .. } => text.as_str(),
        WireBody::Json {
            raw: Some(raw), ..
        } => raw.as_str(),
        _ => "",
    };
    html_looks_like_bot_challenge(ex.response.status, text)
}

fn html_looks_like_bot_challenge(status: u16, body: &str) -> bool {
    let mut sample_len = body.len().min(8192);
    while sample_len > 0 && !body.is_char_boundary(sample_len) {
        sample_len -= 1;
    }
    let prefix = body.get(..sample_len).unwrap_or("").to_ascii_lowercase();
    let markers = [
        "cf-browser-verification",
        "challenge-platform",
        "attention required! | cloudflare",
        "just a moment...",
        "verify you are human",
        "checking your browser before accessing",
        "g-recaptcha",
        "h-captcha",
        "cf-turnstile",
        "ddos-guard",
        "perimeterx",
        "datadome",
        "<title>client challenge</title>",
    ];
    if markers.iter().any(|m| prefix.contains(m)) {
        return true;
    }
    (status == 403 || status == 429)
        && (prefix.contains("<html") || prefix.contains("<!doctype html"))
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
                .map_or(FieldType::String, |first| infer_field_from_value("item", first).field_type);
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

/// Parses a JSON or YAML specification document into [`serde_json::Value`].
fn parse_spec_document(raw: &str) -> Result<serde_json::Value, ToolError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "specification document is empty",
        ));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(v) => return Ok(v),
            Err(json_err) => {
                // Fall back to YAML parser (YAML 1.2 is a superset of JSON and supports flow syntax).
                if let Ok(v) = parse_yaml_to_json(trimmed) {
                    return Ok(v);
                }
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!("invalid OpenAPI JSON: {json_err}"),
                ));
            }
        }
    }
    parse_yaml_to_json(trimmed)
}

/// Pure-Rust YAML 1.2 -> [`serde_json::Value`] parser supporting OpenAPI 3.0/3.1 and Swagger 2.0
/// YAML documents (block & flow mappings/sequences, compact sequences, block scalars `|`/`>`,
/// quoted strings, comments, tags, anchors/aliases `&`/`*`, and `<<` merge keys).
pub fn parse_yaml_to_json(input: &str) -> Result<serde_json::Value, ToolError> {
    let normalized = input.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    let raw_lines: Vec<&str> = normalized.split('\n').collect();
    let mut parser = YamlParser {
        lines: raw_lines,
        idx: 0,
        anchors: BTreeMap::new(),
    };
    parser.skip_blank_and_comments();
    // Skip leading `---` document start marker(s) or YAML directives (`%YAML`, `%TAG`).
    while parser.idx < parser.lines.len() {
        let t = parser.lines[parser.idx].trim();
        if t.starts_with('%') || t == "---" || t.starts_with("--- ") {
            if let Some(rest) = t.strip_prefix("--- ") {
                let rest_trim = strip_yaml_comment(rest).trim();
                if !rest_trim.is_empty() {
                    return parser.parse_inline_value(rest_trim);
                }
            }
            parser.idx += 1;
            parser.skip_blank_and_comments();
        } else {
            break;
        }
    }
    if parser.idx >= parser.lines.len() {
        return Err(ToolError::new(ErrorKind::Usage, "empty YAML document"));
    }
    let indent = yaml_indent(parser.lines[parser.idx]);
    parser.parse_block(indent)
}

struct YamlParser<'a> {
    lines: Vec<&'a str>,
    idx: usize,
    anchors: BTreeMap<String, serde_json::Value>,
}

fn yaml_indent(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn strip_yaml_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'#' if i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t' => {
                    return &s[..i];
                }
                _ => {}
            }
        }
        i += 1;
    }
    s
}

/// Finds the top-level mapping separator `:` in a YAML line (outside quotes and flow brackets).
fn find_yaml_colon(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.saturating_sub(1),
                b':' if depth == 0 => {
                    let at_end = i + 1 == bytes.len();
                    let next_ws = !at_end && matches!(bytes[i + 1], b' ' | b'\t');
                    if at_end || next_ws {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn unquote_yaml_key(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        return t[1..t.len() - 1].replace("''", "'");
    }
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        if let Ok(serde_json::Value::String(s)) = serde_json::from_str::<serde_json::Value>(t) {
            return s;
        }
        return t[1..t.len() - 1].to_string();
    }
    t.to_string()
}

fn parse_yaml_scalar(raw: &str) -> serde_json::Value {
    let t = raw.trim();
    if t.is_empty() || matches!(t, "null" | "Null" | "NULL" | "~") {
        return serde_json::Value::Null;
    }
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        return serde_json::Value::String(t[1..t.len() - 1].replace("''", "'"));
    }
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            return v;
        }
        return serde_json::Value::String(t[1..t.len() - 1].to_string());
    }
    match t {
        "true" | "True" | "TRUE" => return serde_json::Value::Bool(true),
        "false" | "False" | "FALSE" => return serde_json::Value::Bool(false),
        _ => {}
    }
    if let Ok(n) = t.parse::<i64>() {
        return serde_json::Value::Number(n.into());
    }
    if let Ok(f) = t.parse::<f64>()
        && f.is_finite()
        && let Some(num) = serde_json::Number::from_f64(f)
    {
        return serde_json::Value::Number(num);
    }
    serde_json::Value::String(t.to_string())
}

fn strip_yaml_tag_and_anchor(raw: &str) -> (Option<String>, &str) {
    let mut s = raw.trim();
    let mut anchor: Option<String> = None;
    for _ in 0..2 {
        if let Some(after_amp) = s.strip_prefix('&') {
            let end = after_amp
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(after_amp.len());
            let name = &after_amp[..end];
            if !name.is_empty() {
                anchor = Some(name.to_string());
            }
            s = after_amp[end..].trim_start();
        } else if let Some(after_bang) = s.strip_prefix('!') {
            let end = after_bang
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(after_bang.len());
            s = after_bang[end..].trim_start();
        } else {
            break;
        }
    }
    (anchor, s)
}

impl<'a> YamlParser<'a> {
    fn skip_blank_and_comments(&mut self) {
        while self.idx < self.lines.len() {
            let t = self.lines[self.idx].trim();
            if t.is_empty() || t.starts_with('#') {
                self.idx += 1;
            } else {
                break;
            }
        }
    }

    fn is_doc_end(&self) -> bool {
        if self.idx >= self.lines.len() {
            return true;
        }
        let t = self.lines[self.idx].trim();
        t == "..." || t == "---"
    }

    fn parse_block(&mut self, min_indent: usize) -> Result<serde_json::Value, ToolError> {
        self.skip_blank_and_comments();
        if self.is_doc_end() {
            return Ok(serde_json::Value::Null);
        }
        let line = self.lines[self.idx];
        let indent = yaml_indent(line);
        if indent < min_indent {
            return Ok(serde_json::Value::Null);
        }
        let content = strip_yaml_comment(&line[indent..]).trim();
        if content.starts_with('{') || content.starts_with('[') {
            return self.parse_multiline_flow();
        }
        if content == "-" || content.starts_with("- ") {
            return self.parse_sequence(indent);
        }
        if find_yaml_colon(content).is_some() {
            return self.parse_mapping(indent);
        }
        self.idx += 1;
        self.parse_inline_value(content)
    }

    fn parse_sequence(&mut self, seq_indent: usize) -> Result<serde_json::Value, ToolError> {
        let mut items = Vec::new();
        while self.idx < self.lines.len() {
            self.skip_blank_and_comments();
            if self.is_doc_end() {
                break;
            }
            let line = self.lines[self.idx];
            let indent = yaml_indent(line);
            if indent != seq_indent {
                break;
            }
            let rest_raw = &line[indent..];
            if !(rest_raw == "-" || rest_raw.starts_with("- ")) {
                break;
            }
            let after_dash = rest_raw.strip_prefix('-').unwrap_or("").trim_start();
            let after_dash_clean = strip_yaml_comment(after_dash).trim();
            self.idx += 1;

            if after_dash_clean.is_empty() {
                self.skip_blank_and_comments();
                if self.idx < self.lines.len() && yaml_indent(self.lines[self.idx]) > seq_indent {
                    let child_indent = yaml_indent(self.lines[self.idx]);
                    items.push(self.parse_block(child_indent)?);
                } else {
                    items.push(serde_json::Value::Null);
                }
            } else if after_dash_clean.starts_with('{') || after_dash_clean.starts_with('[') {
                items.push(self.parse_flow_starting_with(after_dash_clean)?);
            } else if matches!(
                after_dash_clean.as_bytes().first(),
                Some(b'|' | b'>')
            ) && is_block_scalar_header(after_dash_clean)
            {
                let text = self.parse_block_scalar(after_dash_clean, seq_indent);
                items.push(serde_json::Value::String(text));
            } else if let Some(colon_pos) = find_yaml_colon(after_dash_clean) {
                // Inline mapping entry starting on the `- ` line (e.g. `- name: foo`).
                let item_indent = indent
                    + 1
                    + rest_raw
                        .strip_prefix('-')
                        .unwrap_or("")
                        .bytes()
                        .take_while(|&b| b == b' ')
                        .count();
                let mut map = serde_json::Map::new();
                self.insert_mapping_entry(
                    &mut map,
                    after_dash_clean,
                    colon_pos,
                    item_indent,
                )?;
                // Continue reading subsequent keys aligned with `item_indent`.
                self.parse_mapping_into(&mut map, item_indent)?;
                items.push(serde_json::Value::Object(map));
            } else {
                let (anchor, val_str) = strip_yaml_tag_and_anchor(after_dash_clean);
                let val = if val_str.is_empty() {
                    self.skip_blank_and_comments();
                    if self.idx < self.lines.len() && yaml_indent(self.lines[self.idx]) > seq_indent
                    {
                        let child_indent = yaml_indent(self.lines[self.idx]);
                        self.parse_block(child_indent)?
                    } else {
                        serde_json::Value::Null
                    }
                } else {
                    let full_val = self.consume_plain_scalar_continuations(val_str, seq_indent);
                    self.parse_inline_value(&full_val)?
                };
                if let Some(a) = anchor {
                    self.anchors.insert(a, val.clone());
                }
                items.push(val);
            }
        }
        Ok(serde_json::Value::Array(items))
    }

    fn parse_mapping(&mut self, map_indent: usize) -> Result<serde_json::Value, ToolError> {
        let mut map = serde_json::Map::new();
        self.parse_mapping_into(&mut map, map_indent)?;
        Ok(serde_json::Value::Object(map))
    }

    fn parse_mapping_into(
        &mut self,
        map: &mut serde_json::Map<String, serde_json::Value>,
        map_indent: usize,
    ) -> Result<(), ToolError> {
        while self.idx < self.lines.len() {
            self.skip_blank_and_comments();
            if self.is_doc_end() {
                break;
            }
            let line = self.lines[self.idx];
            let indent = yaml_indent(line);
            if indent != map_indent {
                break;
            }
            let content = strip_yaml_comment(&line[indent..]).trim();
            if content == "-" || content.starts_with("- ") {
                break;
            }
            let Some(colon_pos) = find_yaml_colon(content) else {
                break;
            };
            self.idx += 1;
            self.insert_mapping_entry(map, content, colon_pos, map_indent)?;
        }
        Ok(())
    }

    fn insert_mapping_entry(
        &mut self,
        map: &mut serde_json::Map<String, serde_json::Value>,
        content: &str,
        colon_pos: usize,
        parent_indent: usize,
    ) -> Result<(), ToolError> {
        let key = unquote_yaml_key(&content[..colon_pos]);
        let raw_val = content[colon_pos + 1..].trim();
        let (anchor, val_str) = strip_yaml_tag_and_anchor(raw_val);

        let value = if val_str.is_empty() {
            self.skip_blank_and_comments();
            if self.idx < self.lines.len() && !self.is_doc_end() {
                let next_line = self.lines[self.idx];
                let next_indent = yaml_indent(next_line);
                let next_trim = next_line[next_indent..].trim();
                if next_indent > parent_indent {
                    self.parse_block(next_indent)?
                } else if next_indent == parent_indent
                    && (next_trim == "-" || next_trim.starts_with("- "))
                {
                    // Compact sequence indented at the same level as its mapping key.
                    self.parse_sequence(next_indent)?
                } else {
                    serde_json::Value::Null
                }
            } else {
                serde_json::Value::Null
            }
        } else if matches!(val_str.as_bytes().first(), Some(b'|' | b'>'))
            && is_block_scalar_header(val_str)
        {
            serde_json::Value::String(self.parse_block_scalar(val_str, parent_indent))
        } else if val_str.starts_with('{') || val_str.starts_with('[') {
            self.parse_flow_starting_with(val_str)?
        } else {
            let full_val = self.consume_plain_scalar_continuations(val_str, parent_indent);
            self.parse_inline_value(&full_val)?
        };

        if let Some(a) = anchor {
            self.anchors.insert(a, value.clone());
        }

        if key == "<<" {
            match value {
                serde_json::Value::Object(merge_map) => {
                    for (mk, mv) in merge_map {
                        map.entry(mk).or_insert(mv);
                    }
                }
                serde_json::Value::Array(arr) => {
                    for elem in arr {
                        if let serde_json::Value::Object(merge_map) = elem {
                            for (mk, mv) in merge_map {
                                map.entry(mk).or_insert(mv);
                            }
                        }
                    }
                }
                _ => {}
            }
        } else {
            map.insert(key, value);
        }
        Ok(())
    }

    fn parse_block_scalar(&mut self, header: &str, parent_indent: usize) -> String {
        let folded = header.starts_with('>');
        let chomp_strip = header.contains('-');
        let chomp_keep = header.contains('+');
        let mut block_indent: Option<usize> = None;
        let mut collected: Vec<String> = Vec::new();

        while self.idx < self.lines.len() {
            let line = self.lines[self.idx];
            if line.trim().is_empty() {
                collected.push(String::new());
                self.idx += 1;
                continue;
            }
            let ind = yaml_indent(line);
            let target_ind = match block_indent {
                Some(b) => b,
                None => {
                    if ind <= parent_indent {
                        break;
                    }
                    block_indent = Some(ind);
                    ind
                }
            };
            if ind < target_ind {
                break;
            }
            collected.push(line[target_ind..].to_string());
            self.idx += 1;
        }

        while !chomp_keep && collected.last().is_some_and(|l| l.is_empty()) {
            collected.pop();
        }

        let mut out = if folded {
            let mut s = String::new();
            for (i, line) in collected.iter().enumerate() {
                if i > 0 {
                    if line.is_empty() || collected[i - 1].is_empty() {
                        s.push('\n');
                    } else {
                        s.push(' ');
                    }
                }
                s.push_str(line);
            }
            s
        } else {
            collected.join("\n")
        };

        if !chomp_strip && !out.is_empty() {
            out.push('\n');
        }
        out
    }

    fn parse_multiline_flow(&mut self) -> Result<serde_json::Value, ToolError> {
        let start = strip_yaml_comment(self.lines[self.idx].trim()).trim().to_string();
        self.idx += 1;
        self.parse_flow_starting_with(&start)
    }

    fn parse_flow_starting_with(&mut self, first: &str) -> Result<serde_json::Value, ToolError> {
        let mut buf = first.to_string();
        while !flow_is_balanced(&buf) && self.idx < self.lines.len() {
            buf.push(' ');
            buf.push_str(strip_yaml_comment(self.lines[self.idx]).trim());
            self.idx += 1;
        }
        let mut cursor = FlowCursor {
            src: buf.as_bytes(),
            pos: 0,
            anchors: &self.anchors,
        };
        cursor.parse_value()
    }

    fn parse_inline_value(&self, raw: &str) -> Result<serde_json::Value, ToolError> {
        let t = raw.trim();
        if let Some(alias) = t.strip_prefix('*') {
            let name = alias.trim();
            return Ok(self
                .anchors
                .get(name)
                .cloned()
                .unwrap_or(serde_json::Value::Null));
        }
        if t.starts_with('{') || t.starts_with('[') {
            let mut cursor = FlowCursor {
                src: t.as_bytes(),
                pos: 0,
                anchors: &self.anchors,
            };
            return cursor.parse_value();
        }
        Ok(parse_yaml_scalar(t))
    }

    fn consume_plain_scalar_continuations(&mut self, first: &str, parent_indent: usize) -> String {
        let trimmed = first.trim();
        if trimmed.starts_with('"') {
            let mut out = trimmed.to_string();
            while !yaml_double_quote_closed(&out) && self.idx < self.lines.len() {
                let line = self.lines[self.idx];
                self.idx += 1;
                let t = line.trim();
                if t.is_empty() {
                    out.push('\n');
                } else {
                    out.push(' ');
                    out.push_str(t);
                }
            }
            return out;
        }
        if trimmed.starts_with('\'') {
            let mut out = trimmed.to_string();
            while !yaml_single_quote_closed(&out) && self.idx < self.lines.len() {
                let line = self.lines[self.idx];
                self.idx += 1;
                let t = line.trim();
                if t.is_empty() {
                    out.push('\n');
                } else {
                    out.push(' ');
                    out.push_str(t);
                }
            }
            return out;
        }
        if trimmed.starts_with('*')
            || trimmed.starts_with('{')
            || trimmed.starts_with('[')
        {
            return trimmed.to_string();
        }
        let mut out = trimmed.to_string();
        while self.idx < self.lines.len() {
            let line = self.lines[self.idx];
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t == "---" || t == "..." {
                break;
            }
            let ind = yaml_indent(line);
            if ind <= parent_indent {
                break;
            }
            let cont = strip_yaml_comment(&line[ind..]).trim();
            if cont.is_empty() {
                break;
            }
            out.push(' ');
            out.push_str(cont);
            self.idx += 1;
        }
        out
    }
}

fn yaml_double_quote_closed(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' {
        return false;
    }
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'"' {
            return true;
        }
        i += 1;
    }
    false
}

fn yaml_single_quote_closed(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'\'' {
        return false;
    }
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            return true;
        }
        i += 1;
    }
    false
}

fn is_block_scalar_header(s: &str) -> bool {
    let rest = s.get(1..).unwrap_or("").trim();
    rest.chars()
        .all(|c| matches!(c, '-' | '+' | '0'..='9'))
}

fn flow_is_balanced(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth -= 1,
                _ => {}
            }
        }
        i += 1;
    }
    !in_single && !in_double && depth <= 0
}

const MAX_FLOW_DEPTH: usize = 64;

struct FlowCursor<'a> {
    src: &'a [u8],
    pos: usize,
    anchors: &'a BTreeMap<String, serde_json::Value>,
}

impl<'a> FlowCursor<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<serde_json::Value, ToolError> {
        self.parse_value_depth(0)
    }

    fn parse_value_depth(&mut self, depth: usize) -> Result<serde_json::Value, ToolError> {
        if depth > MAX_FLOW_DEPTH {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("YAML flow nesting depth exceeds maximum of {MAX_FLOW_DEPTH}"),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => Ok(self.parse_double_quoted()),
            Some(b'\'') => Ok(self.parse_single_quoted()),
            Some(_) => Ok(self.parse_plain_flow_scalar()),
            None => Ok(serde_json::Value::Null),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<serde_json::Value, ToolError> {
        if depth > MAX_FLOW_DEPTH {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("YAML flow nesting depth exceeds maximum of {MAX_FLOW_DEPTH}"),
            ));
        }
        self.pos += 1; // '['
        let mut out = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            if self.peek().is_none() {
                break;
            }
            let before = self.pos;
            out.push(self.parse_value_depth(depth)?);
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            }
            if self.pos <= before {
                // Unexpected delimiter (e.g. `}`, `:`) made zero progress; advance to prevent CWE-835 infinite loop.
                self.pos = (before + 1).min(self.src.len());
            }
        }
        Ok(serde_json::Value::Array(out))
    }

    fn parse_object(&mut self, depth: usize) -> Result<serde_json::Value, ToolError> {
        if depth > MAX_FLOW_DEPTH {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("YAML flow nesting depth exceeds maximum of {MAX_FLOW_DEPTH}"),
            ));
        }
        self.pos += 1; // '{'
        let mut map = serde_json::Map::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            if self.peek().is_none() {
                break;
            }
            let before = self.pos;
            let key_val = self.parse_value_depth(depth)?;
            let key = match key_val {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            };
            self.skip_ws();
            if self.peek() == Some(b':') {
                self.pos += 1;
                let val = self.parse_value_depth(depth)?;
                map.insert(key, val);
            } else {
                map.insert(key, serde_json::Value::Null);
            }
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            }
            if self.pos <= before {
                // Unexpected delimiter (e.g. `]`) made zero progress; advance to prevent CWE-835 infinite loop.
                self.pos = (before + 1).min(self.src.len());
            }
        }
        Ok(serde_json::Value::Object(map))
    }

    fn parse_double_quoted(&mut self) -> serde_json::Value {
        let start = self.pos;
        self.pos += 1; // '"'
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'\\' {
                self.pos = (self.pos + 2).min(self.src.len());
                continue;
            }
            self.pos += 1;
            if b == b'"' {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.src[start..self.pos]).unwrap_or("\"\"");
        parse_yaml_scalar(slice)
    }

    fn parse_single_quoted(&mut self) -> serde_json::Value {
        let start = self.pos;
        self.pos += 1; // '\''
        while self.pos < self.src.len() {
            if self.src[self.pos] == b'\'' {
                if self.pos + 1 < self.src.len() && self.src[self.pos + 1] == b'\'' {
                    self.pos += 2;
                    continue;
                }
                self.pos += 1;
                break;
            }
            self.pos += 1;
        }
        let slice = std::str::from_utf8(&self.src[start..self.pos]).unwrap_or("''");
        parse_yaml_scalar(slice)
    }

    fn parse_plain_flow_scalar(&mut self) -> serde_json::Value {
        let start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if matches!(b, b',' | b']' | b'}') {
                break;
            }
            if b == b':'
                && (self.pos + 1 >= self.src.len()
                    || matches!(
                        self.src[self.pos + 1],
                        b' ' | b'\t' | b',' | b']' | b'}'
                    ))
            {
                break;
            }
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .unwrap_or("")
            .trim();
        if let Some(alias) = raw.strip_prefix('*') {
            return self
                .anchors
                .get(alias.trim())
                .cloned()
                .unwrap_or(serde_json::Value::Null);
        }
        parse_yaml_scalar(raw)
    }
}

/// Returns `true` if `val` is a GraphQL Introspection JSON response (`{"data":{"__schema":...}}` or `{"__schema":...}`).
fn is_graphql_introspection(val: &serde_json::Value) -> bool {
    val.get("data")
        .and_then(|d| d.get("__schema"))
        .and_then(serde_json::Value::as_object)
        .is_some()
        || val
            .get("__schema")
            .and_then(serde_json::Value::as_object)
            .is_some()
}

/// Synthesizes a [`TargetSpec`] from a GraphQL Introspection JSON document (`CleanRoom`).
pub fn synthesize_from_graphql_introspection(
    cli_name: &str,
    source_name: &str,
    spec_json: &str,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let val = parse_spec_document(spec_json)?;
    synthesize_from_graphql_introspection_value(cli_name, source_name, &val, policy)
}

fn graphql_introspection_type(type_obj: &serde_json::Value) -> (String, bool) {
    let kind = type_obj
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if kind == "NON_NULL" {
        let (inner, _) = type_obj.get("ofType").map_or_else(
            || ("string".to_string(), false),
            graphql_introspection_type,
        );
        return (inner, true);
    }
    if kind == "LIST" {
        return ("array".to_string(), false);
    }
    let name = type_obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let mapped = match name {
        "Int" => "integer",
        "Float" => "number",
        "Boolean" => "boolean",
        _ => "string",
    };
    (mapped.to_string(), false)
}

fn synthesize_from_graphql_introspection_value(
    cli_name: &str,
    source_name: &str,
    val: &serde_json::Value,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let schema = val
        .get("data")
        .and_then(|d| d.get("__schema"))
        .or_else(|| val.get("__schema"))
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            ToolError::new(
                ErrorKind::Usage,
                "GraphQL introspection JSON missing '__schema' object",
            )
        })?;

    let query_type = schema
        .get("queryType")
        .and_then(|q| q.get("name"))
        .and_then(serde_json::Value::as_str);
    let mutation_type = schema
        .get("mutationType")
        .and_then(|m| m.get("name"))
        .and_then(serde_json::Value::as_str);
    let types = schema
        .get("types")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            ToolError::new(
                ErrorKind::Usage,
                "GraphQL introspection '__schema' missing 'types' array",
            )
        })?;

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();

    for t in types {
        let Some(type_name) = t.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let (op_prefix, effects) = if Some(type_name) == query_type {
            ("query", Effects::ReadOnly)
        } else if Some(type_name) == mutation_type {
            ("mutation", Effects::NonIdempotent)
        } else {
            continue;
        };
        let Some(fields) = t.get("fields").and_then(serde_json::Value::as_array) else {
            continue;
        };
        for field in fields {
            let Some(field_name) = field.get("name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if field_name.starts_with("__") {
                continue;
            }
            let slug = to_kebab_flag(field_name).trim_start_matches('-').to_string();
            let command_path = format!("{op_prefix} {slug}");
            let description = field
                .get("description")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(
                    || format!("GraphQL {op_prefix} '{field_name}'"),
                    ToString::to_string,
                );

            let mut params = Vec::new();
            let mut seen_flags = BTreeSet::new();
            if let Some(args) = field.get("args").and_then(serde_json::Value::as_array) {
                for arg in args {
                    let Some(arg_name) = arg.get("name").and_then(serde_json::Value::as_str) else {
                        continue;
                    };
                    let flag = to_kebab_flag(arg_name);
                    if !seen_flags.insert(flag.clone()) {
                        continue;
                    }
                    let (param_type, required) = arg.get("type").map_or_else(
                        || ("string".to_string(), false),
                        graphql_introspection_type,
                    );
                    let arg_desc = arg
                        .get("description")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string);
                    params.push(ParamSpec {
                        default: None,
                        name: arg_name.to_string(),
                        cli_flag: flag,
                        location: ParamLocation::Body,
                        param_type,
                        required,
                        description: arg_desc,
                    });
                }
            }

            let rec = EvidenceRecord::new(
                SourceKind::GraphQlSdl,
                format!("{source_name}#/{type_name}/{field_name}"),
                description.clone(),
                Confidence::Verified,
                serde_json::json!({
                    "operation": op_prefix,
                    "type": type_name,
                    "field": field_name,
                }),
            );
            let ev_id = ledger.insert(rec);
            endpoints.push(EndpointSpec {
                command_path,
                description,
                method: "POST".to_string(),
                path_template: "/graphql".to_string(),
                effects,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive: op_prefix == "mutation"
                    && (field_name.to_ascii_lowercase().contains("delete")
                        || field_name.to_ascii_lowercase().contains("remove")),
                idempotency_header: None,
                static_headers: Vec::new(),
                params,
                output_fields: Vec::new(),
                media_type: Some("application/json".to_string()),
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
            description: format!("CLI generated from GraphQL Introspection '{source_name}'"),
            kind: TargetKind::Spec,
            policy,
            base_url: "https://api.example.com/graphql".to_string(),
            extra_origins: Vec::new(),
            auth: AuthFlow::None,
            auth_alternatives: Vec::new(),
            endpoints,
            unknowns: vec![ResidualUnknown {
                id: "unk_graphql_introspection_endpoint".to_string(),
                kind: "base_url".to_string(),
                question: "GraphQL introspection JSON does not include the live endpoint URL; defaulted to https://api.example.com/graphql.".to_string(),
                suggested_action: format!(
                    "Set {}_BASE_URL at runtime to point to the live GraphQL endpoint.",
                    posix_env_prefix(cli_name)
                ),
                resolved: false,
            }],
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
}

/// Returns `true` if `val` looks like a Postman Collection v2.1 JSON document.
fn is_postman_collection(val: &serde_json::Value) -> bool {
    let Some(info) = val.get("info").and_then(serde_json::Value::as_object) else {
        return false;
    };
    let has_item_arr = val
        .get("item")
        .and_then(serde_json::Value::as_array)
        .is_some();
    if !has_item_arr {
        return false;
    }
    let schema_match = info
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| s.to_ascii_lowercase().contains("collection/v2"));
    schema_match
        || info.contains_key("_postman_id")
        || (val.get("openapi").is_none() && val.get("swagger").is_none())
}

/// Synthesizes a [`TargetSpec`] from a Postman Collection v2.1 JSON document (`CleanRoom`).
pub fn synthesize_from_postman_collection(
    cli_name: &str,
    source_name: &str,
    spec_json: &str,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let val = parse_spec_document(spec_json)?;
    Ok(synthesize_from_postman_value(cli_name, source_name, &val, policy))
}

fn infer_postman_auth(auth_val: &serde_json::Value, cli_name: &str) -> AuthFlow {
    let Some(auth_obj) = auth_val.as_object() else {
        return AuthFlow::None;
    };
    let env_prefix = posix_env_prefix(cli_name);
    let kind = auth_obj
        .get("type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    match kind.as_str() {
        "bearer" => AuthFlow::BearerToken {
            env_var: format!("{env_prefix}_TOKEN"),
            refresh_url: None,
        },
        "basic" => AuthFlow::BasicAuth {
            env_var: format!("{env_prefix}_BASIC_AUTH"),
        },
        "apikey" => {
            let mut key_name = "X-API-Key".to_string();
            let mut placement = ParamLocation::Header;
            if let Some(arr) = auth_obj.get("apikey").and_then(serde_json::Value::as_array) {
                for entry in arr {
                    let k = entry
                        .get("key")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let v = entry
                        .get("value")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    if k.eq_ignore_ascii_case("key") && !v.is_empty() {
                        key_name = v.to_string();
                    } else if k.eq_ignore_ascii_case("in") && v.eq_ignore_ascii_case("query") {
                        placement = ParamLocation::Query;
                    }
                }
            }
            AuthFlow::ApiKey {
                placement,
                name: key_name,
                env_var: format!("{env_prefix}_API_KEY"),
            }
        }
        "oauth2" => AuthFlow::OAuth2Pkce {
            authorize_url: String::new(),
            token_url: String::new(),
            scopes: Vec::new(),
        },
        "awsv4" => AuthFlow::HmacSigning {
            algorithm: "AWS4-HMAC-SHA256".to_string(),
            signed_headers: vec![
                "host".to_string(),
                "x-amz-date".to_string(),
                "x-amz-security-token".to_string(),
            ],
        },
        _ => AuthFlow::None,
    }
}

fn expand_postman_vars(raw: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = raw.to_string();
    for (k, v) in vars {
        if !v.is_empty() {
            out = out.replace(&format!("{{{{{k}}}}}"), v);
        }
    }
    out
}

fn normalize_postman_path_segments(raw_path: &str) -> String {
    let cleaned = raw_path.split('?').next().unwrap_or(raw_path);
    let mut segs = Vec::new();
    for seg in cleaned.split('/') {
        if seg.is_empty() {
            continue;
        }
        if let Some(colon_var) = seg.strip_prefix(':') {
            let name: String = colon_var
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                segs.push(format!("{{{name}}}"));
                continue;
            }
        }
        if let Some(inner) = seg.strip_prefix("{{").and_then(|s| s.strip_suffix("}}")) {
            let name: String = inner
                .trim()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                segs.push(format!("{{{name}}}"));
                continue;
            }
        }
        segs.push(seg.to_string());
    }
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

struct PostmanWalkCtx<'a> {
    cli_name: &'a str,
    source_name: &'a str,
    vars: BTreeMap<String, String>,
    first_https: Option<String>,
    first_http: Option<String>,
    auth: AuthFlow,
    ledger: EvidenceLedger,
    endpoints: Vec<EndpointSpec>,
}

fn walk_postman_items(
    items: &[serde_json::Value],
    folder_prefix: &[String],
    ctx: &mut PostmanWalkCtx<'_>,
) {
    for item in items {
        let item_name = item
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("request")
            .trim();
        if let Some(children) = item.get("item").and_then(serde_json::Value::as_array) {
            let mut next_prefix = folder_prefix.to_vec();
            let slug = to_kebab_flag(item_name).trim_start_matches('-').to_string();
            if !slug.is_empty() && slug != "param" {
                next_prefix.push(slug);
            }
            walk_postman_items(children, &next_prefix, ctx);
            continue;
        }

        let Some(req) = item.get("request") else {
            continue;
        };
        let (method, raw_url, query_arr, path_var_arr, header_arr, body_obj, req_auth, req_desc) =
            if let Some(url_str) = req.as_str() {
                (
                    "GET".to_string(),
                    url_str.to_string(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
            } else if let Some(obj) = req.as_object() {
                let method = obj
                    .get("method")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("GET")
                    .to_ascii_uppercase();
                let url_val = obj.get("url");
                let (url_str, q_arr, v_arr) = match url_val {
                    Some(serde_json::Value::String(s)) => (s.clone(), None, None),
                    Some(serde_json::Value::Object(uobj)) => {
                        let raw = uobj
                            .get("raw")
                            .and_then(serde_json::Value::as_str)
                            .map_or_else(
                                || {
                                    let proto = uobj
                                        .get("protocol")
                                        .and_then(serde_json::Value::as_str)
                                        .unwrap_or("https");
                                    let host = match uobj.get("host") {
                                        Some(serde_json::Value::String(h)) => h.clone(),
                                        Some(serde_json::Value::Array(arr)) => arr
                                            .iter()
                                            .filter_map(serde_json::Value::as_str)
                                            .collect::<Vec<_>>()
                                            .join("."),
                                        _ => String::new(),
                                    };
                                    let path = match uobj.get("path") {
                                        Some(serde_json::Value::String(p)) => p.clone(),
                                        Some(serde_json::Value::Array(arr)) => arr
                                            .iter()
                                            .filter_map(serde_json::Value::as_str)
                                            .collect::<Vec<_>>()
                                            .join("/"),
                                        _ => String::new(),
                                    };
                                    if host.is_empty() {
                                        format!("/{path}")
                                    } else {
                                        format!("{proto}://{host}/{path}")
                                    }
                                },
                                ToString::to_string,
                            );
                        (
                            raw,
                            uobj.get("query").and_then(serde_json::Value::as_array),
                            uobj.get("variable").and_then(serde_json::Value::as_array),
                        )
                    }
                    _ => ("/".to_string(), None, None),
                };
                (
                    method,
                    url_str,
                    q_arr,
                    v_arr,
                    obj.get("header").and_then(serde_json::Value::as_array),
                    obj.get("body").and_then(serde_json::Value::as_object),
                    obj.get("auth"),
                    obj.get("description")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string),
                )
            } else {
                continue;
            };

        if matches!(ctx.auth, AuthFlow::None)
            && let Some(ra) = req_auth
        {
            ctx.auth = infer_postman_auth(ra, ctx.cli_name);
        }

        let expanded_url = expand_postman_vars(&raw_url, &ctx.vars);
        let path_template = if let Ok(parsed) = url::Url::parse(&expanded_url) {
            let origin = parsed.origin().ascii_serialization();
            if origin.starts_with("https://") && ctx.first_https.is_none() {
                ctx.first_https = Some(origin);
            } else if origin.starts_with("http://") && ctx.first_http.is_none() {
                ctx.first_http = Some(origin);
            }
            normalize_postman_path_segments(parsed.path())
        } else {
            // Strip leading `{{baseUrl}}` placeholder if unresolved.
            let stripped = expanded_url
                .find('/')
                .map_or("/", |idx| &expanded_url[idx..]);
            normalize_postman_path_segments(stripped)
        };

        let mut params = Vec::new();
        let mut seen_flags = BTreeSet::new();

        // Path variables from URL template and Postman `url.variable`.
        if let Some(vars_arr) = path_var_arr {
            for pv in vars_arr {
                let Some(k) = pv.get("key").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let flag = to_kebab_flag(k);
                if seen_flags.insert(flag.clone()) {
                    params.push(ParamSpec {
                        default: None,
                        name: k.to_string(),
                        cli_flag: flag,
                        location: ParamLocation::Path,
                        param_type: "string".to_string(),
                        required: true,
                        description: pv
                            .get("description")
                            .and_then(serde_json::Value::as_str)
                            .map(ToString::to_string),
                    });
                }
            }
        }
        for seg in path_template.split('/') {
            if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                let flag = to_kebab_flag(inner);
                if seen_flags.insert(flag.clone()) {
                    params.push(ParamSpec {
                        default: None,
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

        // Query parameters from Postman `url.query` or raw query string.
        if let Some(q_arr) = query_arr {
            for q in q_arr {
                if q.get("disabled")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
                {
                    continue;
                }
                let Some(k) = q.get("key").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                if k.trim().is_empty() {
                    continue;
                }
                let flag = to_kebab_flag(k);
                if seen_flags.insert(flag.clone()) {
                    params.push(ParamSpec {
                        default: None,
                        name: k.to_string(),
                        cli_flag: flag,
                        location: ParamLocation::Query,
                        param_type: "string".to_string(),
                        required: false,
                        description: q
                            .get("description")
                            .and_then(serde_json::Value::as_str)
                            .map(ToString::to_string),
                    });
                }
            }
        } else if let Ok(parsed) = url::Url::parse(&expanded_url) {
            for (k, _) in parsed.query_pairs() {
                let flag = to_kebab_flag(&k);
                if seen_flags.insert(flag.clone()) {
                    params.push(ParamSpec {
                        default: None,
                        name: k.into_owned(),
                        cli_flag: flag,
                        location: ParamLocation::Query,
                        param_type: "string".to_string(),
                        required: false,
                        description: None,
                    });
                }
            }
        }

        // Headers (also infer auth from Authorization / X-API-Key headers if still None).
        if let Some(h_arr) = header_arr {
            for h in h_arr {
                if h.get("disabled")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
                {
                    continue;
                }
                let Some(hk) = h.get("key").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let hv = h
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let lower = hk.to_ascii_lowercase();
                if matches!(ctx.auth, AuthFlow::None) {
                    let env_prefix = posix_env_prefix(ctx.cli_name);
                    if lower == "authorization" && hv.to_ascii_lowercase().starts_with("bearer ") {
                        ctx.auth = AuthFlow::BearerToken {
                            env_var: format!("{env_prefix}_TOKEN"),
                            refresh_url: None,
                        };
                    } else if matches!(lower.as_str(), "x-api-key" | "api-key" | "x-auth-token") {
                        ctx.auth = AuthFlow::ApiKey {
                            placement: ParamLocation::Header,
                            name: hk.to_string(),
                            env_var: format!("{env_prefix}_API_KEY"),
                        };
                    }
                }
            }
        }

        // Request body extraction.
        let mut media_type: Option<String> = None;
        if let Some(bobj) = body_obj {
            let mode = bobj
                .get("mode")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            match mode {
                "raw" => {
                    media_type = Some("application/json".to_string());
                    if let Some(raw_text) = bobj.get("raw").and_then(serde_json::Value::as_str)
                        && let Ok(serde_json::Value::Object(map)) =
                            serde_json::from_str::<serde_json::Value>(raw_text)
                    {
                        for (bk, bv) in map {
                            let flag = to_kebab_flag(&bk);
                            if seen_flags.insert(flag.clone()) {
                                let ptype = match bv {
                                    serde_json::Value::Bool(_) => "boolean",
                                    serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => {
                                        "integer"
                                    }
                                    serde_json::Value::Number(_) => "number",
                                    serde_json::Value::Array(_) => "array",
                                    serde_json::Value::Object(_) => "object",
                                    _ => "string",
                                };
                                params.push(ParamSpec {
                                    default: None,
                                    name: bk,
                                    cli_flag: flag,
                                    location: ParamLocation::Body,
                                    param_type: ptype.to_string(),
                                    required: false,
                                    description: None,
                                });
                            }
                        }
                    }
                }
                "urlencoded" => {
                    media_type = Some("application/x-www-form-urlencoded".to_string());
                    if let Some(arr) = bobj.get("urlencoded").and_then(serde_json::Value::as_array)
                    {
                        for field in arr {
                            let Some(fk) = field.get("key").and_then(serde_json::Value::as_str)
                            else {
                                continue;
                            };
                            let flag = to_kebab_flag(fk);
                            if seen_flags.insert(flag.clone()) {
                                params.push(ParamSpec {
                                    default: None,
                                    name: fk.to_string(),
                                    cli_flag: flag,
                                    location: ParamLocation::Body,
                                    param_type: "string".to_string(),
                                    required: false,
                                    description: None,
                                });
                            }
                        }
                    }
                }
                "formdata" => {
                    media_type = Some("multipart/form-data".to_string());
                    if let Some(arr) = bobj.get("formdata").and_then(serde_json::Value::as_array) {
                        for field in arr {
                            let Some(fk) = field.get("key").and_then(serde_json::Value::as_str)
                            else {
                                continue;
                            };
                            let flag = to_kebab_flag(fk);
                            if seen_flags.insert(flag.clone()) {
                                params.push(ParamSpec {
                                    default: None,
                                    name: fk.to_string(),
                                    cli_flag: flag,
                                    location: ParamLocation::Body,
                                    param_type: "string".to_string(),
                                    required: false,
                                    description: None,
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let item_slug = to_kebab_flag(item_name).trim_start_matches('-').to_string();
        let command_path = if !folder_prefix.is_empty() && !item_slug.is_empty() {
            format!("{} {item_slug}", folder_prefix.join(" "))
        } else {
            derive_command_path(&method, &path_template)
        };
        let description = req_desc.unwrap_or_else(|| format!("{item_name} ({method} {path_template})"));
        let effects = match method.as_str() {
            "GET" | "HEAD" | "OPTIONS" => Effects::ReadOnly,
            "PUT" | "DELETE" => Effects::Idempotent,
            _ => Effects::NonIdempotent,
        };
        let rec = EvidenceRecord::new(
            SourceKind::OpenApi,
            format!("{}#postman:{method}:{path_template}", ctx.source_name),
            description.clone(),
            Confidence::High,
            serde_json::json!({"method": method, "path": path_template, "item": item_name}),
        );
        let ev_id = ctx.ledger.insert(rec);
        ctx.endpoints.push(EndpointSpec {
            command_path,
            description,
            method: method.clone(),
            path_template,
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

fn synthesize_from_postman_value(
    cli_name: &str,
    source_name: &str,
    val: &serde_json::Value,
    policy: PolicyMode,
) -> SynthesisBundle {
    let title = val
        .get("info")
        .and_then(|i| i.get("name"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or(cli_name);

    let mut vars = BTreeMap::new();
    if let Some(var_arr) = val.get("variable").and_then(serde_json::Value::as_array) {
        for v in var_arr {
            if let (Some(k), Some(val_str)) = (
                v.get("key").and_then(serde_json::Value::as_str),
                v.get("value").and_then(serde_json::Value::as_str),
            ) {
                vars.insert(k.to_string(), val_str.to_string());
            }
        }
    }

    let collection_auth = val
        .get("auth")
        .map_or(AuthFlow::None, |a| infer_postman_auth(a, cli_name));

    let mut ctx = PostmanWalkCtx {
        cli_name,
        source_name,
        vars,
        first_https: None,
        first_http: None,
        auth: collection_auth,
        ledger: EvidenceLedger::new(),
        endpoints: Vec::new(),
    };

    if let Some(items) = val.get("item").and_then(serde_json::Value::as_array) {
        walk_postman_items(items, &[], &mut ctx);
    }

    deduplicate_command_paths(&mut ctx.endpoints);

    let (base_url, has_server) = match ctx.first_https.or(ctx.first_http) {
        Some(u) => (u, true),
        None => ("https://api.example.com".to_string(), false),
    };
    let mut unknowns = Vec::new();
    if !has_server {
        unknowns.push(ResidualUnknown {
            id: "unk_postman_base_url".to_string(),
            kind: "base_url".to_string(),
            question: "Postman collection contains only templated or relative URLs; defaulted to https://api.example.com.".to_string(),
            suggested_action: format!(
                "Set {}_BASE_URL at runtime to the target API host.",
                posix_env_prefix(cli_name)
            ),
            resolved: false,
        });
    }

    SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!("CLI generated from Postman collection '{title}'"),
            kind: TargetKind::Spec,
            policy,
            base_url,
            extra_origins: Vec::new(),
            auth: ctx.auth,
            auth_alternatives: Vec::new(),
            endpoints: ctx.endpoints,
            unknowns,
        },
        scrubbed_exchanges: Vec::new(),
        ledger: ctx.ledger,
    }
}

fn strip_proto_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            let ch = bytes[i] as char;
            out.push(ch);
            if ch == '\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if ch == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn find_matching_brace(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn normalize_google_http_path(raw: &str) -> String {
    // Convert `{topic=projects/*/topics/*}` -> `{topic}`.
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw.trim();
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            out.push_str(&rest[open..]);
            rest = "";
            break;
        };
        let inside = &after_open[..close];
        let var_name = inside.split('=').next().unwrap_or(inside).trim();
        let simple_var = var_name.rsplit('.').next().unwrap_or(var_name);
        out.push('{');
        out.push_str(simple_var);
        out.push('}');
        rest = &after_open[close + 1..];
    }
    out.push_str(rest);
    if out.starts_with('/') {
        out
    } else {
        format!("/{out}")
    }
}

fn map_proto_scalar_type(proto_ty: &str) -> &'static str {
    match proto_ty {
        "int32" | "int64" | "uint32" | "uint64" | "sint32" | "sint64" | "fixed32" | "fixed64"
        | "sfixed32" | "sfixed64" => "integer",
        "float" | "double" => "number",
        "bool" => "boolean",
        _ => "string",
    }
}

/// Synthesizes a [`TargetSpec`] from a gRPC `.proto` definition (`CleanRoom`), extracting
/// `package`, `service`, `rpc` methods, request message fields, `option (google.api.default_host)`,
/// and `option (google.api.http)` REST transcoding annotations.
pub fn synthesize_from_proto(
    cli_name: &str,
    source_name: &str,
    proto_src: &str,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let clean = strip_proto_comments(proto_src);

    let package_name = Regex::new(r"\bpackage\s+([A-Za-z0-9_.]+)\s*;")
        .ok()
        .and_then(|re| re.captures(&clean))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default();

    // Parse top-level message fields so RPC request params can be populated when defined in the same file.
    let mut message_fields: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    if let (Ok(msg_re), Ok(field_re)) = (
        Regex::new(r"\bmessage\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{"),
        Regex::new(
            r"(?m)^\s*(?:optional\s+|repeated\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\d+",
        ),
    ) {
        for cap in msg_re.captures_iter(&clean) {
            let Some(m_full) = cap.get(0) else { continue };
            let Some(m_name) = cap.get(1) else { continue };
            let open_idx = m_full.end().saturating_sub(1);
            let Some(close_idx) = find_matching_brace(&clean, open_idx) else {
                continue;
            };
            let body = &clean[open_idx + 1..close_idx];
            let mut fields = Vec::new();
            for fcap in field_re.captures_iter(body) {
                if let (Some(ft), Some(fnm)) = (fcap.get(1), fcap.get(2)) {
                    let ftype = ft.as_str();
                    if matches!(ftype, "message" | "enum" | "oneof" | "reserved" | "option") {
                        continue;
                    }
                    fields.push((
                        fnm.as_str().to_string(),
                        map_proto_scalar_type(ftype).to_string(),
                    ));
                }
            }
            message_fields.insert(m_name.as_str().to_string(), fields);
        }
    }

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();
    let mut default_host: Option<String> = None;

    let svc_re = Regex::new(r"\bservice\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
        .map_err(|e| ToolError::new(ErrorKind::Internal, format!("proto service regex: {e}")))?;
    let rpc_re = Regex::new(
        r"\brpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*(\{|;)",
    )
    .map_err(|e| ToolError::new(ErrorKind::Internal, format!("proto rpc regex: {e}")))?;
    let host_re = Regex::new(r#"option\s+\(google\.api\.default_host\)\s*=\s*"([^"]+)""#)
        .map_err(|e| ToolError::new(ErrorKind::Internal, format!("proto host regex: {e}")))?;
    let http_re = Regex::new(r#"\b(get|post|put|delete|patch)\s*:\s*"([^"]+)""#)
        .map_err(|e| ToolError::new(ErrorKind::Internal, format!("proto http regex: {e}")))?;

    for cap in svc_re.captures_iter(&clean) {
        let Some(m_full) = cap.get(0) else { continue };
        let Some(svc_m) = cap.get(1) else { continue };
        let service_name = svc_m.as_str();
        let open_idx = m_full.end().saturating_sub(1);
        let Some(close_idx) = find_matching_brace(&clean, open_idx) else {
            continue;
        };
        let svc_body = &clean[open_idx + 1..close_idx];

        if default_host.is_none()
            && let Some(hcap) = host_re.captures(svc_body)
            && let Some(hm) = hcap.get(1)
        {
            let h = hm.as_str().trim();
            if !h.is_empty() {
                default_host = Some(if h.starts_with("http://") || h.starts_with("https://") {
                    h.to_string()
                } else {
                    format!("https://{h}")
                });
            }
        }

        let svc_slug = to_kebab_flag(service_name)
            .trim_start_matches('-')
            .to_string();

        for rcap in rpc_re.captures_iter(svc_body) {
            let Some(rpc_m) = rcap.get(1) else { continue };
            let Some(req_m) = rcap.get(3) else { continue };
            let Some(resp_m) = rcap.get(5) else { continue };
            let Some(term_m) = rcap.get(6) else { continue };
            let rpc_name = rpc_m.as_str();
            let req_type = req_m.as_str();
            let resp_type = resp_m.as_str();
            let resp_streaming = rcap.get(4).is_some();

            let mut http_annotation: Option<(String, String)> = None;
            if term_m.as_str() == "{" {
                let rpc_open = term_m.start();
                if let Some(rpc_close) = find_matching_brace(svc_body, rpc_open) {
                    let rpc_opts = &svc_body[rpc_open + 1..rpc_close];
                    if rpc_opts.contains("google.api.http")
                        && let Some(hcap) = http_re.captures(rpc_opts)
                        && let (Some(hm), Some(hp)) = (hcap.get(1), hcap.get(2))
                    {
                        http_annotation = Some((
                            hm.as_str().to_ascii_uppercase(),
                            normalize_google_http_path(hp.as_str()),
                        ));
                    }
                }
            }

            let (method, path_template, media_type) = match http_annotation {
                Some((m, p)) => (m, p, Some("application/json".to_string())),
                None => {
                    let full_svc = if package_name.is_empty() {
                        service_name.to_string()
                    } else {
                        format!("{package_name}.{service_name}")
                    };
                    (
                        "POST".to_string(),
                        format!("/{full_svc}/{rpc_name}"),
                        Some("application/grpc".to_string()),
                    )
                }
            };

            let rpc_slug = to_kebab_flag(rpc_name).trim_start_matches('-').to_string();
            let command_path = format!("{svc_slug} {rpc_slug}");
            let effects = match method.as_str() {
                "GET" => Effects::ReadOnly,
                "PUT" | "DELETE" => Effects::Idempotent,
                _ => Effects::NonIdempotent,
            };

            let mut params = Vec::new();
            let mut seen_flags = BTreeSet::new();
            for seg in path_template.split('/') {
                if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    let flag = to_kebab_flag(inner);
                    if seen_flags.insert(flag.clone()) {
                        params.push(ParamSpec {
                            default: None,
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
            let short_req = req_type.rsplit('.').next().unwrap_or(req_type);
            if let Some(fields) = message_fields.get(short_req) {
                let loc = if method == "GET" {
                    ParamLocation::Query
                } else {
                    ParamLocation::Body
                };
                for (fname, ftype) in fields {
                    let flag = to_kebab_flag(fname);
                    if seen_flags.insert(flag.clone()) {
                        params.push(ParamSpec {
                            default: None,
                            name: fname.clone(),
                            cli_flag: flag,
                            location: loc,
                            param_type: ftype.clone(),
                            required: false,
                            description: Some(format!("Field '{fname}' of {short_req}")),
                        });
                    }
                }
            }

            let description = format!(
                "gRPC {service_name}.{rpc_name} ({req_type} -> {resp_type})"
            );
            let rec = EvidenceRecord::new(
                SourceKind::ProtoDescriptor,
                format!("{source_name}#{service_name}.{rpc_name}"),
                description.clone(),
                Confidence::Verified,
                serde_json::json!({
                    "package": package_name,
                    "service": service_name,
                    "rpc": rpc_name,
                    "method": method,
                    "path": path_template,
                }),
            );
            let ev_id = ledger.insert(rec);
            endpoints.push(EndpointSpec {
                command_path,
                description,
                method: method.clone(),
                path_template,
                effects,
                output_kind: if resp_streaming {
                    OutputKind::Stream
                } else {
                    OutputKind::Data
                },
                cardinality: if resp_streaming {
                    None
                } else {
                    Some(Cardinality::Single)
                },
                pagination: None,
                destructive: method == "DELETE"
                    || rpc_name.to_ascii_lowercase().starts_with("delete"),
                idempotency_header: None,
                static_headers: Vec::new(),
                params,
                output_fields: Vec::new(),
                media_type,
                evidence_ids: vec![ev_id],
            });
        }
    }

    if endpoints.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("no gRPC service/rpc declarations found in '{source_name}'"),
        ));
    }

    deduplicate_command_paths(&mut endpoints);

    let (base_url, has_host) = match default_host {
        Some(h) => (h, true),
        None => ("https://api.example.com".to_string(), false),
    };
    let mut unknowns = Vec::new();
    if !has_host {
        unknowns.push(ResidualUnknown {
            id: "unk_proto_base_url".to_string(),
            kind: "base_url".to_string(),
            question: "Protobuf definition declares no google.api.default_host; defaulted to https://api.example.com.".to_string(),
            suggested_action: format!(
                "Set {}_BASE_URL at runtime to the target gRPC/HTTP-transcoding endpoint.",
                posix_env_prefix(cli_name)
            ),
            resolved: false,
        });
    }

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!(
                "CLI generated from gRPC proto '{}'",
                if package_name.is_empty() {
                    source_name
                } else {
                    package_name.as_str()
                }
            ),
            kind: TargetKind::Spec,
            policy,
            base_url,
            extra_origins: Vec::new(),
            auth: AuthFlow::None,
            auth_alternatives: Vec::new(),
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
}

// ============================================================================
// AsyncAPI 2.x & 3.0 Specification Parser (JSON & YAML)
// ============================================================================

/// Returns `true` when a parsed JSON/YAML document is an AsyncAPI 2.x or 3.0 specification.
pub fn is_asyncapi_spec(val: &serde_json::Value) -> bool {
    val.get("asyncapi")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

/// Synthesizes a [`TargetSpec`] from an AsyncAPI 2.x or 3.0 specification (JSON or YAML, `CleanRoom`).
pub fn synthesize_from_asyncapi(
    cli_name: &str,
    source_name: &str,
    raw_text: &str,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let val = parse_spec_document(raw_text)?;
    if !is_asyncapi_spec(&val) {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("document '{source_name}' is not an AsyncAPI specification (missing top-level 'asyncapi' string)"),
        ));
    }
    synthesize_from_asyncapi_value(cli_name, source_name, &val, policy)
}

fn asyncapi_protocol_to_transport(protocol: &str) -> TransportProtocol {
    match protocol.trim().to_ascii_lowercase().as_str() {
        "ws" | "wss" | "websocket" | "websockets" => TransportProtocol::WebSocket,
        "sse" | "server-sent-events" => TransportProtocol::Sse,
        _ => TransportProtocol::Http11,
    }
}

fn expand_server_variables(raw: &str, srv: &serde_json::Value) -> String {
    let mut expanded = raw.trim().to_string();
    if let Some(vars) = srv.get("variables").and_then(serde_json::Value::as_object) {
        for (var_name, var_def) in vars {
            if let Some(default_val) = var_def.get("default").and_then(serde_json::Value::as_str) {
                expanded = expanded.replace(&format!("{{{var_name}}}"), default_val);
            }
        }
    }
    expanded
}

fn resolve_asyncapi_servers(
    root: &serde_json::Value,
) -> (String, Vec<String>, TransportProtocol, bool, Vec<String>) {
    let mut resolved_urls: Vec<(String, TransportProtocol)> = Vec::new();
    let mut preferred_sec_keys: Vec<String> = Vec::new();

    if let Some(servers) = root.get("servers").and_then(serde_json::Value::as_object) {
        let mut srv_keys: Vec<&str> = servers.keys().map(String::as_str).collect();
        srv_keys.sort_unstable();
        for key in srv_keys {
            let Some(raw_srv) = servers.get(key) else {
                continue;
            };
            let srv = resolve_openapi_ref(root, raw_srv);
            let protocol = srv
                .get("protocol")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let transport = asyncapi_protocol_to_transport(&protocol);

            // AsyncAPI 2.x uses `url`; AsyncAPI 3.0 uses `host` + optional `pathname`.
            let raw_endpoint = if let Some(u) = srv.get("url").and_then(serde_json::Value::as_str) {
                expand_server_variables(u, srv)
            } else if let Some(host) = srv.get("host").and_then(serde_json::Value::as_str) {
                let expanded_host = expand_server_variables(host, srv);
                let pathname = srv
                    .get("pathname")
                    .and_then(serde_json::Value::as_str)
                    .map(|p| expand_server_variables(p, srv))
                    .unwrap_or_default();
                if pathname.is_empty() {
                    expanded_host
                } else if pathname.starts_with('/') {
                    format!("{}{}", expanded_host.trim_end_matches('/'), pathname)
                } else {
                    format!("{}/{}", expanded_host.trim_end_matches('/'), pathname)
                }
            } else {
                String::new()
            };

            if !raw_endpoint.is_empty() {
                let normalized = if raw_endpoint.contains("://") {
                    raw_endpoint.trim_end_matches('/').to_string()
                } else {
                    let scheme = match protocol.as_str() {
                        "ws" | "wss" | "http" | "https" => protocol.as_str(),
                        "sse" | "" => "https",
                        other => other,
                    };
                    format!("{scheme}://{}", raw_endpoint.trim_end_matches('/'))
                };
                if !resolved_urls.iter().any(|(u, _)| u == &normalized) {
                    resolved_urls.push((normalized, transport));
                }
            }

            // Collect server-level security references (2.x `{ "name": [] }` or 3.0 `{ "$ref": "#/components/securitySchemes/name" }`).
            if let Some(sec_arr) = srv.get("security").and_then(serde_json::Value::as_array) {
                for entry in sec_arr {
                    if let Some(ref_str) = entry.get("$ref").and_then(serde_json::Value::as_str) {
                        if let Some(name) = ref_str.strip_prefix("#/components/securitySchemes/")
                            && !preferred_sec_keys.iter().any(|k| k == name)
                        {
                            preferred_sec_keys.push(name.to_string());
                        }
                    } else if let Some(obj) = entry.as_object() {
                        let mut ks: Vec<&str> = obj.keys().map(String::as_str).collect();
                        ks.sort_unstable();
                        for k in ks {
                            if !preferred_sec_keys.iter().any(|x| x == k) {
                                preferred_sec_keys.push(k.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    if resolved_urls.is_empty() {
        return (
            "https://api.example.com".to_string(),
            Vec::new(),
            TransportProtocol::Http11,
            false,
            preferred_sec_keys,
        );
    }

    // Prefer wss:// / https:// / ws:// / http:// servers over non-HTTP broker schemes if multiple exist.
    let primary_idx = resolved_urls
        .iter()
        .position(|(u, _)| {
            let l = u.to_ascii_lowercase();
            l.starts_with("wss://") || l.starts_with("https://")
        })
        .or_else(|| {
            resolved_urls.iter().position(|(u, _)| {
                let l = u.to_ascii_lowercase();
                l.starts_with("ws://") || l.starts_with("http://")
            })
        })
        .unwrap_or(0);

    let (base_url, primary_transport) = resolved_urls[primary_idx].clone();
    let extra_origins: Vec<String> = resolved_urls
        .into_iter()
        .enumerate()
        .filter(|(idx, _)| *idx != primary_idx)
        .map(|(_, (u, _))| u)
        .collect();

    (base_url, extra_origins, primary_transport, true, preferred_sec_keys)
}

fn infer_asyncapi_auth_flows(
    root: &serde_json::Value,
    cli_name: &str,
    base_url: &str,
    preferred_sec_keys: &[String],
) -> (AuthFlow, Vec<AuthFlow>) {
    let env_prefix = posix_env_prefix(cli_name);
    let mut discovered: Vec<AuthFlow> = Vec::new();

    if let Some(schemes) = root
        .get("components")
        .and_then(|c| c.get("securitySchemes"))
        .and_then(serde_json::Value::as_object)
    {
        let mut ordered_keys: Vec<&str> = Vec::new();
        for pref in preferred_sec_keys {
            if schemes.contains_key(pref.as_str())
                && !ordered_keys.contains(&pref.as_str())
            {
                ordered_keys.push(pref.as_str());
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
                .map_or(5, |s| openapi_scheme_priority(root, s));
            let pb = schemes
                .get(*b)
                .map_or(5, |s| openapi_scheme_priority(root, s));
            pa.cmp(&pb).then_with(|| a.cmp(b))
        });
        ordered_keys.extend(fallback_keys);

        for key in ordered_keys {
            let Some(raw_scheme) = schemes.get(key) else {
                continue;
            };
            if let Some(flow) = parse_security_scheme_entry(
                root,
                key,
                raw_scheme,
                &env_prefix,
                base_url,
                &discovered,
            ) && !matches!(flow, AuthFlow::None)
                && !discovered.contains(&flow)
            {
                discovered.push(flow);
            }
        }
    }

    // AsyncAPI 3.0 also allows inline security scheme objects directly inside `servers.<srv>.security`.
    if let Some(servers) = root.get("servers").and_then(serde_json::Value::as_object) {
        let mut srv_keys: Vec<&str> = servers.keys().map(String::as_str).collect();
        srv_keys.sort_unstable();
        for srv_key in srv_keys {
            if let Some(sec_arr) = servers
                .get(srv_key)
                .and_then(|s| s.get("security"))
                .and_then(serde_json::Value::as_array)
            {
                for (idx, entry) in sec_arr.iter().enumerate() {
                    if entry.get("type").is_some() {
                        let synth_key = format!("{srv_key}_sec_{idx}");
                        if let Some(flow) = parse_security_scheme_entry(
                            root,
                            &synth_key,
                            entry,
                            &env_prefix,
                            base_url,
                            &discovered,
                        ) && !matches!(flow, AuthFlow::None)
                            && !discovered.contains(&flow)
                        {
                            discovered.push(flow);
                        }
                    }
                }
            }
        }
    }

    let mut iter = discovered.into_iter();
    match iter.next() {
        Some(primary) => (primary, iter.collect()),
        None => (AuthFlow::None, Vec::new()),
    }
}

fn extract_asyncapi_channel_params(
    root: &serde_json::Value,
    ch: &serde_json::Value,
    path_tpl: &str,
) -> Vec<ParamSpec> {
    let mut params: Vec<ParamSpec> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    if let Some(param_map) = ch.get("parameters").and_then(serde_json::Value::as_object) {
        let mut keys: Vec<&str> = param_map.keys().map(String::as_str).collect();
        keys.sort_unstable();
        for key in keys {
            let Some(raw_p) = param_map.get(key) else {
                continue;
            };
            let p = resolve_openapi_ref(root, raw_p);
            let description = p
                .get("description")
                .and_then(serde_json::Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let param_type = p
                .get("schema")
                .and_then(|s| s.get("type"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("string")
                .to_string();
            if seen.insert(key.to_string()) {
                params.push(ParamSpec {
                    default: None,
                    name: key.to_string(),
                    cli_flag: to_kebab_flag(key),
                    location: ParamLocation::Path,
                    param_type,
                    required: true,
                    description,
                });
            }
        }
    }

    // Ensure any `{param}` placeholder in the channel address is represented as a Path param.
    let mut rest = path_tpl;
    while let Some(open) = rest.find('{') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            break;
        };
        let p_name = after_open[..close].trim();
        if !p_name.is_empty() && seen.insert(p_name.to_string()) {
            params.push(ParamSpec {
                default: None,
                name: p_name.to_string(),
                cli_flag: to_kebab_flag(p_name),
                location: ParamLocation::Path,
                param_type: "string".to_string(),
                required: true,
                description: None,
            });
        }
        rest = &after_open[close + 1..];
    }

    params
}

fn extract_asyncapi_payload_params(
    root: &serde_json::Value,
    msg_holder: &serde_json::Value,
    seen_flags: &mut BTreeSet<String>,
) -> Vec<ParamSpec> {
    let mut out = Vec::new();
    let mut message_objs: Vec<&serde_json::Value> = Vec::new();

    if let Some(m) = msg_holder.get("message") {
        let resolved = resolve_openapi_ref(root, m);
        if let Some(one_of) = resolved.get("oneOf").and_then(serde_json::Value::as_array) {
            for item in one_of {
                message_objs.push(resolve_openapi_ref(root, item));
            }
        } else {
            message_objs.push(resolved);
        }
    }
    if let Some(msgs) = msg_holder.get("messages") {
        if let Some(arr) = msgs.as_array() {
            for item in arr {
                message_objs.push(resolve_openapi_ref(root, item));
            }
        } else if let Some(obj) = msgs.as_object() {
            let mut ks: Vec<&str> = obj.keys().map(String::as_str).collect();
            ks.sort_unstable();
            for k in ks {
                if let Some(item) = obj.get(k) {
                    message_objs.push(resolve_openapi_ref(root, item));
                }
            }
        }
    }

    for msg in message_objs {
        let Some(raw_payload) = msg.get("payload") else {
            continue;
        };
        let payload = resolve_openapi_ref(root, raw_payload);
        let required_set: BTreeSet<&str> = payload
            .get("required")
            .and_then(serde_json::Value::as_array)
            .map(|arr| arr.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        if let Some(props) = payload.get("properties").and_then(serde_json::Value::as_object) {
            let mut prop_keys: Vec<&str> = props.keys().map(String::as_str).collect();
            prop_keys.sort_unstable();
            for prop_name in prop_keys {
                let flag = to_kebab_flag(prop_name);
                if !seen_flags.insert(flag.clone()) {
                    continue;
                }
                let Some(raw_prop) = props.get(prop_name) else {
                    continue;
                };
                let prop = resolve_openapi_ref(root, raw_prop);
                let param_type = prop
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("string")
                    .to_string();
                let description = prop
                    .get("description")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                out.push(ParamSpec {
                    default: None,
                    name: prop_name.to_string(),
                    cli_flag: flag,
                    location: ParamLocation::Body,
                    param_type,
                    required: required_set.contains(prop_name),
                    description,
                });
            }
        }
    }
    out
}

fn asyncapi_channel_command_path(address: &str, action: &str) -> String {
    let mut segs: Vec<String> = Vec::new();
    for raw_seg in address.split(['/', '.', ':']) {
        let trimmed = raw_seg.trim();
        if trimmed.is_empty() || (trimmed.starts_with('{') && trimmed.ends_with('}')) {
            continue;
        }
        let clean = sanitize_command_segment(trimmed);
        if clean != "root" && !clean.is_empty() {
            segs.push(clean);
        }
    }
    if segs.is_empty() {
        segs.push("channel".to_string());
    }
    // Keep command paths concise (at most 2 resource segments + action verb).
    if segs.len() > 2 {
        segs = segs[segs.len() - 2..].to_vec();
    }
    segs.push(sanitize_command_segment(action));
    segs.join(" ")
}

fn asyncapi_method_and_media(
    transport: &TransportProtocol,
    is_send: bool,
) -> (String, OutputKind, Option<String>, Effects) {
    match transport {
        TransportProtocol::WebSocket => (
            "WS".to_string(),
            OutputKind::Stream,
            Some("application/json".to_string()),
            if is_send {
                Effects::NonIdempotent
            } else {
                Effects::ReadOnly
            },
        ),
        TransportProtocol::Sse => (
            "SSE".to_string(),
            OutputKind::Stream,
            Some("text/event-stream".to_string()),
            Effects::ReadOnly,
        ),
        _ => (
            if is_send {
                "POST".to_string()
            } else {
                "GET".to_string()
            },
            OutputKind::Stream,
            Some("application/json".to_string()),
            if is_send {
                Effects::NonIdempotent
            } else {
                Effects::ReadOnly
            },
        ),
    }
}

fn synthesize_from_asyncapi_value(
    cli_name: &str,
    source_name: &str,
    val: &serde_json::Value,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let asyncapi_version = val
        .get("asyncapi")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("2.0.0")
        .trim();
    let title = val
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(cli_name);
    let version = val
        .get("info")
        .and_then(|i| i.get("version"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("0.1.0")
        .to_string();

    let (base_url, extra_origins, primary_transport, has_explicit_server, preferred_sec_keys) =
        resolve_asyncapi_servers(val);
    let (auth, auth_alternatives) =
        infer_asyncapi_auth_flows(val, cli_name, &base_url, &preferred_sec_keys);

    let mut ledger = EvidenceLedger::new();
    let mut endpoints: Vec<EndpointSpec> = Vec::new();
    let mut unknowns: Vec<ResidualUnknown> = Vec::new();

    if !has_explicit_server {
        unknowns.push(ResidualUnknown {
            id: "unk_asyncapi_base_url".to_string(),
            kind: "base_url".to_string(),
            question: "AsyncAPI specification declares no server entry; defaulted to https://api.example.com.".to_string(),
            suggested_action: format!(
                "Set {}_BASE_URL at runtime or add a `servers` entry to the AsyncAPI spec.",
                posix_env_prefix(cli_name)
            ),
            resolved: false,
        });
    }

    let channels_map = val.get("channels").and_then(serde_json::Value::as_object);
    let mut covered_channels: BTreeSet<String> = BTreeSet::new();

    // AsyncAPI 3.0 `operations` object referencing `channels`.
    if let Some(operations) = val.get("operations").and_then(serde_json::Value::as_object) {
        let mut op_keys: Vec<&str> = operations.keys().map(String::as_str).collect();
        op_keys.sort_unstable();
        for op_id in op_keys {
            let Some(raw_op) = operations.get(op_id) else {
                continue;
            };
            let op = resolve_openapi_ref(val, raw_op);
            let action = op
                .get("action")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("receive")
                .trim()
                .to_ascii_lowercase();
            let is_send = action == "send" || action == "publish";

            let (ch_key, ch_obj): (String, &serde_json::Value) = match op.get("channel") {
                Some(ch_ref) => {
                    if let Some(ref_str) = ch_ref.get("$ref").and_then(serde_json::Value::as_str) {
                        let key = ref_str
                            .strip_prefix("#/channels/")
                            .unwrap_or(op_id)
                            .replace("~1", "/")
                            .replace("~0", "~");
                        let resolved = resolve_openapi_ref(val, ch_ref);
                        (key, resolved)
                    } else {
                        (op_id.to_string(), ch_ref)
                    }
                }
                None => (op_id.to_string(), op),
            };
            covered_channels.insert(ch_key.clone());

            let address = ch_obj
                .get("address")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(ch_key.as_str());
            let path_template = if address.starts_with('/') {
                address.to_string()
            } else {
                format!("/{address}")
            };

            let (method, output_kind, media_type, effects) =
                asyncapi_method_and_media(&primary_transport, is_send);
            let command_path = asyncapi_channel_command_path(address, &action);
            let description = op
                .get("summary")
                .or_else(|| op.get("description"))
                .or_else(|| ch_obj.get("description"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(
                    || format!("AsyncAPI {action} on channel '{address}'"),
                    ToString::to_string,
                );

            let mut params = extract_asyncapi_channel_params(val, ch_obj, &path_template);
            let mut seen_flags: BTreeSet<String> =
                params.iter().map(|p| p.cli_flag.clone()).collect();
            if is_send {
                params.extend(extract_asyncapi_payload_params(val, op, &mut seen_flags));
                params.extend(extract_asyncapi_payload_params(val, ch_obj, &mut seen_flags));
            }

            let rec = EvidenceRecord::new(
                SourceKind::OpenApi,
                format!("{source_name}#/operations/{op_id}"),
                description.clone(),
                Confidence::Verified,
                serde_json::json!({
                    "asyncapi": asyncapi_version,
                    "operation": op_id,
                    "action": action,
                    "channel": address,
                    "transport": format!("{primary_transport:?}"),
                }),
            );
            let ev_id = ledger.insert(rec);
            endpoints.push(EndpointSpec {
                command_path,
                description,
                method,
                path_template,
                effects,
                output_kind,
                cardinality: None,
                pagination: None,
                destructive: false,
                idempotency_header: None,
                static_headers: Vec::new(),
                params,
                output_fields: Vec::new(),
                media_type,
                evidence_ids: vec![ev_id],
            });
        }
    }

    // AsyncAPI 2.x `channels.<channel>.{subscribe, publish}` (and any AsyncAPI 3.0 channels without operations).
    if let Some(channels) = channels_map {
        let mut ch_keys: Vec<&str> = channels.keys().map(String::as_str).collect();
        ch_keys.sort_unstable();
        for ch_key in ch_keys {
            let Some(raw_ch) = channels.get(ch_key) else {
                continue;
            };
            let ch = resolve_openapi_ref(val, raw_ch);
            let address = ch
                .get("address")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(ch_key);
            let path_template = if address.starts_with('/') {
                address.to_string()
            } else {
                format!("/{address}")
            };

            let mut emitted_for_channel = false;
            for action in ["subscribe", "publish"] {
                let Some(raw_op) = ch.get(action) else {
                    continue;
                };
                emitted_for_channel = true;
                let op = resolve_openapi_ref(val, raw_op);
                let is_send = action == "publish";
                let (method, output_kind, media_type, effects) =
                    asyncapi_method_and_media(&primary_transport, is_send);
                let command_path = asyncapi_channel_command_path(address, action);
                let description = op
                    .get("summary")
                    .or_else(|| op.get("description"))
                    .or_else(|| ch.get("description"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map_or_else(
                        || format!("AsyncAPI {action} on channel '{address}'"),
                        ToString::to_string,
                    );

                let mut params = extract_asyncapi_channel_params(val, ch, &path_template);
                let mut seen_flags: BTreeSet<String> =
                    params.iter().map(|p| p.cli_flag.clone()).collect();
                if is_send {
                    params.extend(extract_asyncapi_payload_params(val, op, &mut seen_flags));
                }

                let rec = EvidenceRecord::new(
                    SourceKind::OpenApi,
                    format!("{source_name}#/channels/{ch_key}/{action}"),
                    description.clone(),
                    Confidence::Verified,
                    serde_json::json!({
                        "asyncapi": asyncapi_version,
                        "channel": address,
                        "action": action,
                        "transport": format!("{primary_transport:?}"),
                    }),
                );
                let ev_id = ledger.insert(rec);
                endpoints.push(EndpointSpec {
                    command_path,
                    description,
                    method,
                    path_template: path_template.clone(),
                    effects,
                    output_kind,
                    cardinality: None,
                    pagination: None,
                    destructive: false,
                    idempotency_header: None,
                    static_headers: Vec::new(),
                    params,
                    output_fields: Vec::new(),
                    media_type,
                    evidence_ids: vec![ev_id],
                });
            }

            if !emitted_for_channel && !covered_channels.contains(ch_key) {
                let (method, output_kind, media_type, effects) =
                    asyncapi_method_and_media(&primary_transport, false);
                let command_path = asyncapi_channel_command_path(address, "subscribe");
                let description = ch
                    .get("description")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map_or_else(
                        || format!("Subscribe to AsyncAPI channel '{address}'"),
                        ToString::to_string,
                    );
                let params = extract_asyncapi_channel_params(val, ch, &path_template);
                let rec = EvidenceRecord::new(
                    SourceKind::OpenApi,
                    format!("{source_name}#/channels/{ch_key}"),
                    description.clone(),
                    Confidence::Verified,
                    serde_json::json!({
                        "asyncapi": asyncapi_version,
                        "channel": address,
                        "action": "subscribe",
                        "transport": format!("{primary_transport:?}"),
                    }),
                );
                let ev_id = ledger.insert(rec);
                endpoints.push(EndpointSpec {
                    command_path,
                    description,
                    method,
                    path_template,
                    effects,
                    output_kind,
                    cardinality: None,
                    pagination: None,
                    destructive: false,
                    idempotency_header: None,
                    static_headers: Vec::new(),
                    params,
                    output_fields: Vec::new(),
                    media_type,
                    evidence_ids: vec![ev_id],
                });
            }
        }
    }

    if endpoints.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("AsyncAPI document '{source_name}' declares no channels or operations"),
        ));
    }

    deduplicate_command_paths(&mut endpoints);

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version,
            description: format!("CLI generated from AsyncAPI {asyncapi_version} spec '{title}'"),
            kind: TargetKind::Spec,
            policy,
            base_url,
            extra_origins,
            auth,
            auth_alternatives,
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
}

// ============================================================================
// WSDL 1.1 & 2.0 / SOAP XML Parser (Pure Rust, Zero Extra Crate Deps)
// ============================================================================

/// Returns `true` when raw XML text looks like a WSDL 1.1 or WSDL 2.0 SOAP service description.
pub fn is_wsdl_document(raw: &str) -> bool {
    let prefix_len = raw
        .char_indices()
        .nth(8192)
        .map_or(raw.len(), |(idx, _)| idx);
    let sample = raw[..prefix_len].to_ascii_lowercase();
    sample.contains("schemas.xmlsoap.org/wsdl")
        || sample.contains("w3.org/ns/wsdl")
        || sample.contains("<definitions")
        || sample.contains("<wsdl:definitions")
        || (sample.contains("<description") && sample.contains("soap"))
}

#[derive(Debug, Clone)]
struct XmlTagEvent {
    is_closing: bool,
    is_self_closing: bool,
    prefix: Option<String>,
    local_name: String,
    attrs: BTreeMap<String, String>,
}

fn unescape_xml_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn split_xml_qname(qname: &str) -> (Option<String>, String) {
    match qname.split_once(':') {
        Some((p, l)) => (
            Some(p.trim().to_ascii_lowercase()),
            l.trim().to_ascii_lowercase(),
        ),
        None => (None, qname.trim().to_ascii_lowercase()),
    }
}

fn scan_xml_tags(xml: &str) -> Vec<XmlTagEvent> {
    let mut events = Vec::new();
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // Skip XML comments `<!-- ... -->`.
        if xml[i..].starts_with("<!--") {
            if let Some(end) = xml[i + 4..].find("-->") {
                i += 4 + end + 3;
                continue;
            }
            break;
        }
        // Skip CDATA `<![CDATA[ ... ]]>`.
        if xml[i..].starts_with("<![CDATA[") {
            if let Some(end) = xml[i + 9..].find("]]>") {
                i += 9 + end + 3;
                continue;
            }
            break;
        }
        // Skip processing instructions `<? ... ?>` and declarations `<!...>`.
        if bytes.get(i + 1).is_some_and(|&b| b == b'?' || b == b'!') {
            if let Some(end) = xml[i + 2..].find('>') {
                i += 2 + end + 1;
                continue;
            }
            break;
        }

        // Find matching closing `>` while respecting quoted attribute values.
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < len {
            let b = bytes[j];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'>' {
                break;
            }
            j += 1;
        }
        if j >= len {
            break;
        }

        let inner = xml[i + 1..j].trim();
        i = j + 1;
        if inner.is_empty() {
            continue;
        }

        let is_closing = inner.starts_with('/');
        let is_self_closing = !is_closing && inner.ends_with('/');
        let body = inner
            .trim_start_matches('/')
            .trim_end_matches('/')
            .trim();
        if body.is_empty() {
            continue;
        }

        // Extract tag name (up to first ASCII whitespace).
        let name_end = body
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(body.len());
        let (prefix, local_name) = split_xml_qname(&body[..name_end]);
        let mut attrs = BTreeMap::new();

        if !is_closing && name_end < body.len() {
            let attr_src = &body[name_end..];
            let ab = attr_src.as_bytes();
            let mut k = 0usize;
            while k < ab.len() {
                while k < ab.len() && ab[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k >= ab.len() {
                    break;
                }
                let key_start = k;
                while k < ab.len() && ab[k] != b'=' && !ab[k].is_ascii_whitespace() {
                    k += 1;
                }
                let raw_key = attr_src[key_start..k].trim();
                while k < ab.len() && ab[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k >= ab.len() || ab[k] != b'=' {
                    continue;
                }
                k += 1;
                while k < ab.len() && ab[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k >= ab.len() {
                    break;
                }
                let val_str = if ab[k] == b'"' || ab[k] == b'\'' {
                    let q = ab[k];
                    k += 1;
                    let val_start = k;
                    while k < ab.len() && ab[k] != q {
                        k += 1;
                    }
                    let s = &attr_src[val_start..k];
                    if k < ab.len() {
                        k += 1;
                    }
                    s
                } else {
                    let val_start = k;
                    while k < ab.len() && !ab[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    &attr_src[val_start..k]
                };
                if !raw_key.is_empty() {
                    let (_, attr_local) = split_xml_qname(raw_key);
                    let unescaped = unescape_xml_entities(val_str.trim());
                    attrs.insert(attr_local, unescaped);
                }
            }
        }

        events.push(XmlTagEvent {
            is_closing,
            is_self_closing,
            prefix,
            local_name,
            attrs,
        });
    }

    events
}

#[derive(Debug, Default, Clone)]
struct WsdlOperationInfo {
    name: String,
    soap_action: Option<String>,
    input_message: Option<String>,
}

/// Synthesizes a [`TargetSpec`] from a WSDL 1.1 or WSDL 2.0 / SOAP XML specification (`CleanRoom`).
pub fn synthesize_from_wsdl(
    cli_name: &str,
    source_name: &str,
    raw_text: &str,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let tags = scan_xml_tags(raw_text);

    let mut service_name: Option<String> = None;
    let mut doc_name: Option<String> = None;
    let mut target_namespace: Option<String> = None;
    let mut addresses: Vec<String> = Vec::new();
    let mut operations: BTreeMap<String, WsdlOperationInfo> = BTreeMap::new();
    let mut message_parts: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();

    // Stack tracks `(local_name, optional_name_attr)` of open XML elements.
    let mut stack: Vec<(String, Option<String>)> = Vec::new();

    for ev in &tags {
        if ev.is_closing {
            if let Some(pos) = stack.iter().rposition(|(n, _)| n == &ev.local_name) {
                stack.truncate(pos);
            }
            continue;
        }

        let name_attr = ev.attrs.get("name").cloned();
        let in_port_type = stack
            .iter()
            .any(|(n, _)| n == "porttype" || n == "interface");
        let in_binding = stack.iter().any(|(n, _)| n == "binding");
        let in_service = stack.iter().any(|(n, _)| n == "service");
        let current_message = stack
            .iter()
            .rev()
            .find(|(n, _)| n == "message")
            .and_then(|(_, nm)| nm.clone());
        let current_operation = stack
            .iter()
            .rev()
            .find(|(n, _)| n == "operation")
            .and_then(|(_, nm)| nm.clone());

        match ev.local_name.as_str() {
            "definitions" | "description" => {
                if doc_name.is_none() {
                    doc_name = name_attr.clone().filter(|s| !s.is_empty());
                }
                if target_namespace.is_none() {
                    target_namespace = ev
                        .attrs
                        .get("targetnamespace")
                        .cloned()
                        .filter(|s| !s.is_empty());
                }
            }
            "service" => {
                if service_name.is_none() {
                    service_name = name_attr.clone().filter(|s| !s.is_empty());
                }
            }
            "address" => {
                let is_soap_or_http = ev
                    .prefix
                    .as_deref()
                    .is_none_or(|p| p.contains("soap") || p == "http");
                if (is_soap_or_http || in_service)
                    && let Some(loc) = ev.attrs.get("location")
                {
                    let trimmed = loc.trim();
                    let lower = trimmed.to_ascii_lowercase();
                    if (lower.starts_with("http://") || lower.starts_with("https://"))
                        && !addresses.iter().any(|a| a == trimmed)
                    {
                        addresses.push(trimmed.to_string());
                    }
                }
            }
            "endpoint" => {
                // WSDL 2.0 `<endpoint name="..." binding="..." address="https://..."/>`
                if let Some(addr) = ev.attrs.get("address") {
                    let trimmed = addr.trim();
                    let lower = trimmed.to_ascii_lowercase();
                    if (lower.starts_with("http://") || lower.starts_with("https://"))
                        && !addresses.iter().any(|a| a == trimmed)
                    {
                        addresses.push(trimmed.to_string());
                    }
                }
            }
            "part" => {
                if let (Some(msg_name), Some(part_name)) = (&current_message, &name_attr)
                    && !part_name.is_empty()
                {
                    let raw_ty = ev
                        .attrs
                        .get("type")
                        .or_else(|| ev.attrs.get("element"))
                        .map_or("string", String::as_str);
                    let (_, ty_local) = split_xml_qname(raw_ty);
                    let param_type = match ty_local.as_str() {
                        "int" | "integer" | "long" | "short" => "integer",
                        "float" | "double" | "decimal" => "number",
                        "boolean" | "bool" => "boolean",
                        _ => "string",
                    };
                    message_parts
                        .entry(msg_name.clone())
                        .or_default()
                        .push((part_name.clone(), param_type.to_string()));
                }
            }
            "operation" => {
                // Distinguish `<soap:operation soapAction="..."/>` inside `<binding>/<operation>` from `<wsdl:operation name="..."/>`.
                let is_soap_op = ev
                    .prefix
                    .as_deref()
                    .is_some_and(|p| p.contains("soap"))
                    || ev.attrs.contains_key("soapaction");

                if is_soap_op && in_binding {
                    if let Some(op_name) = &current_operation
                        && let Some(action) = ev.attrs.get("soapaction")
                    {
                        let entry = operations
                            .entry(op_name.clone())
                            .or_insert_with(|| WsdlOperationInfo {
                                name: op_name.clone(),
                                ..Default::default()
                            });
                        if entry.soap_action.is_none() || !action.is_empty() {
                            entry.soap_action = Some(action.clone());
                        }
                    }
                } else if in_port_type {
                    if let Some(op_name) = name_attr.as_deref().filter(|s| !s.is_empty()) {
                        operations
                            .entry(op_name.to_string())
                            .or_insert_with(|| WsdlOperationInfo {
                                name: op_name.to_string(),
                                ..Default::default()
                            });
                    }
                } else if in_binding {
                    // WSDL 1.1 `<binding><operation name="...">` or WSDL 2.0 `<binding><operation ref="tns:Op" wsoap:action="..."/>`.
                    let op_name_opt = name_attr
                        .clone()
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            ev.attrs.get("ref").map(|r| {
                                r.split_once(':')
                                    .map_or_else(|| r.clone(), |(_, l)| l.to_string())
                            })
                        });
                    if let Some(op_name) = op_name_opt {
                        let entry = operations
                            .entry(op_name.clone())
                            .or_insert_with(|| WsdlOperationInfo {
                                name: op_name.clone(),
                                ..Default::default()
                            });
                        if let Some(action) = ev
                            .attrs
                            .get("soapaction")
                            .or_else(|| ev.attrs.get("action"))
                        {
                            entry.soap_action = Some(action.clone());
                        }
                    }
                }
            }
            "input" => {
                if in_port_type
                    && let Some(op_name) = &current_operation
                    && let Some(msg_ref) = ev.attrs.get("message").or_else(|| ev.attrs.get("element"))
                {
                    let msg_local = msg_ref
                        .split_once(':')
                        .map_or_else(|| msg_ref.clone(), |(_, l)| l.to_string());
                    if let Some(entry) = operations.get_mut(op_name) {
                        entry.input_message = Some(msg_local);
                    }
                }
            }
            _ => {}
        }

        if !ev.is_self_closing {
            let stack_name = if ev.local_name == "operation" && in_binding && name_attr.is_none() {
                ev.attrs.get("ref").map(|r| {
                    r.split_once(':')
                        .map_or_else(|| r.clone(), |(_, l)| l.to_string())
                })
            } else {
                name_attr
            };
            stack.push((ev.local_name.clone(), stack_name));
        }
    }

    if operations.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("WSDL document '{source_name}' declares no <portType>/<interface>/<binding> operations"),
        ));
    }

    let resolved_service = service_name
        .or(doc_name)
        .unwrap_or_else(|| cli_name.to_string());
    let service_slug = sanitize_command_segment(&resolved_service);

    // Prefer https:// over http:// for base_url.
    let primary_addr_idx = addresses
        .iter()
        .position(|a| a.to_ascii_lowercase().starts_with("https://"))
        .unwrap_or(0);
    let (base_url, extra_origins, has_address) = if addresses.is_empty() {
        ("https://api.example.com/soap".to_string(), Vec::new(), false)
    } else {
        let primary = addresses[primary_addr_idx]
            .trim_end_matches('/')
            .to_string();
        let extras: Vec<String> = addresses
            .iter()
            .enumerate()
            .filter(|(idx, _)| *idx != primary_addr_idx)
            .map(|(_, a)| a.trim_end_matches('/').to_string())
            .collect();
        (primary, extras, true)
    };

    let mut unknowns = Vec::new();
    if !has_address {
        unknowns.push(ResidualUnknown {
            id: "unk_wsdl_base_url".to_string(),
            kind: "base_url".to_string(),
            question: "WSDL specification declares no <soap:address> or <endpoint> URL; defaulted to https://api.example.com/soap.".to_string(),
            suggested_action: format!(
                "Set {}_BASE_URL at runtime to the SOAP service endpoint URL.",
                posix_env_prefix(cli_name)
            ),
            resolved: false,
        });
    }

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();

    for op in operations.values() {
        let op_slug = sanitize_command_segment(&op.name);
        let command_path = if service_slug == "root" || service_slug.is_empty() {
            format!("soap {op_slug}")
        } else {
            format!("{service_slug} {op_slug}")
        };
        let lower_op = op.name.to_ascii_lowercase();
        let effects = if lower_op.starts_with("get")
            || lower_op.starts_with("list")
            || lower_op.starts_with("describe")
            || lower_op.starts_with("query")
            || lower_op.starts_with("find")
            || lower_op.starts_with("fetch")
        {
            Effects::ReadOnly
        } else if lower_op.starts_with("delete")
            || lower_op.starts_with("remove")
            || lower_op.starts_with("update")
            || lower_op.starts_with("set")
        {
            Effects::Idempotent
        } else {
            Effects::NonIdempotent
        };
        let destructive = lower_op.starts_with("delete") || lower_op.starts_with("remove");

        let mut static_headers = Vec::new();
        if let Some(action) = op.soap_action.as_deref().filter(|a| !a.is_empty()) {
            static_headers.push(("SOAPAction".to_string(), action.to_string()));
        }

        let mut params = vec![ParamSpec {
            default: None,
            name: "SOAPAction".to_string(),
            cli_flag: "--soap-action".to_string(),
            location: ParamLocation::Header,
            param_type: "string".to_string(),
            required: false,
            description: Some(match op.soap_action.as_deref() {
                Some(act) if !act.is_empty() => format!("SOAPAction header (default: {act})"),
                _ => format!("SOAPAction header for SOAP operation '{}'", op.name),
            }),
        }];

        let mut seen_flags: BTreeSet<String> =
            params.iter().map(|p| p.cli_flag.clone()).collect();
        if let Some(msg_name) = &op.input_message
            && let Some(parts) = message_parts.get(msg_name)
        {
            for (part_name, part_type) in parts {
                let flag = to_kebab_flag(part_name);
                if seen_flags.insert(flag.clone()) {
                    params.push(ParamSpec {
                        default: None,
                        name: part_name.clone(),
                        cli_flag: flag,
                        location: ParamLocation::Body,
                        param_type: part_type.clone(),
                        required: false,
                        description: Some(format!("SOAP body part '{part_name}'")),
                    });
                }
            }
        }

        let description = match op.soap_action.as_deref().filter(|a| !a.is_empty()) {
            Some(act) => format!("Invoke SOAP operation '{}' (SOAPAction: {act})", op.name),
            None => format!("Invoke SOAP operation '{}'", op.name),
        };
        let rec = EvidenceRecord::new(
            SourceKind::OpenApi,
            format!("{source_name}#/wsdl/{resolved_service}/{}", op.name),
            description.clone(),
            Confidence::Verified,
            serde_json::json!({
                "service": resolved_service,
                "operation": op.name,
                "soapAction": op.soap_action,
                "targetNamespace": target_namespace,
            }),
        );
        let ev_id = ledger.insert(rec);
        endpoints.push(EndpointSpec {
            command_path,
            description,
            method: "POST".to_string(),
            path_template: "/".to_string(),
            effects,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            destructive,
            idempotency_header: None,
            static_headers,
            params,
            output_fields: Vec::new(),
            media_type: Some("text/xml".to_string()),
            evidence_ids: vec![ev_id],
        });
    }

    deduplicate_command_paths(&mut endpoints);

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!("CLI generated from WSDL SOAP service '{resolved_service}'"),
            kind: TargetKind::Spec,
            policy,
            base_url,
            extra_origins,
            auth: AuthFlow::None,
            auth_alternatives: Vec::new(),
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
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

    #[test]
    fn yaml_openapi_31_and_swagger_20_parse_and_synthesize() {
        let oas31_yaml = r#"
openapi: 3.1.0
info:
  title: OpenAI Sample YAML
  version: "1.0"
servers:
  - url: https://api.openai.com/v1
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /chat/completions:
    post:
      summary: Create chat completion
      requestBody:
        content:
          application/json:
            schema:
              type: object
              required: [model]
              properties:
                model:
                  type: string
                max_tokens:
                  type: [integer, "null"]
                stream:
                  type: [boolean, "null"]
      responses:
        "200":
          description: OK
          content:
            text/event-stream:
              schema:
                type: string
"#;
        let bundle = synthesize_from_openapi(
            "openai-cli",
            "openai.yaml",
            oas31_yaml,
            PolicyMode::CleanRoom,
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "https://api.openai.com/v1");
        assert_eq!(bundle.target.endpoints.len(), 1);
        let ep = &bundle.target.endpoints[0];
        assert_eq!(ep.output_kind, OutputKind::Stream);
        let max_tok = ep.params.iter().find(|p| p.name == "max_tokens").unwrap();
        assert_eq!(max_tok.param_type, "integer");
        let stream_p = ep.params.iter().find(|p| p.name == "stream").unwrap();
        assert_eq!(stream_p.param_type, "boolean");

        let sw2_yaml = r#"
swagger: "2.0"
info:
  title: Jira YAML
host: jira.example.com
basePath: /rest/api/2
schemes:
  - http
  - https
securityDefinitions:
  basicAuth:
    type: basic
paths:
  /issue/{issueIdOrKey}:
    get:
      summary: Get issue
      parameters:
      - name: issueIdOrKey
        in: path
        required: true
        type: string
"#;
        let sw_bundle = synthesize_from_openapi(
            "jira-cli",
            "jira.yml",
            sw2_yaml,
            PolicyMode::CleanRoom,
        )
        .unwrap();
        assert_eq!(sw_bundle.target.base_url, "https://jira.example.com/rest/api/2");
        assert_eq!(sw_bundle.target.endpoints.len(), 1);
        assert!(matches!(sw_bundle.target.auth, AuthFlow::BasicAuth { .. }));
    }

    #[test]
    fn openapi_31_nullable_array_types_and_webhooks_without_paths() {
        let webhooks_only = r#"{
            "openapi": "3.1.0",
            "info": { "title": "Adyen Webhooks" },
            "servers": [{ "url": "https://webhooks.adyen.test" }],
            "webhooks": {
                "standardNotification": {
                    "post": {
                        "summary": "Receive standard notification",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "attempt": { "type": ["integer", "null"] },
                                            "live": { "type": ["boolean", "null"] },
                                            "items": { "type": ["array", "null"] }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#;
        let bundle = synthesize_from_openapi(
            "03-adyen-webhooks",
            "adyen.json",
            webhooks_only,
            PolicyMode::CleanRoom,
        )
        .unwrap();
        assert_eq!(bundle.target.endpoints.len(), 1);
        let ep = &bundle.target.endpoints[0];
        assert_eq!(ep.path_template, "/webhooks/standardNotification");
        assert_eq!(
            ep.params.iter().find(|p| p.name == "attempt").unwrap().param_type,
            "integer"
        );
        assert_eq!(
            ep.params.iter().find(|p| p.name == "live").unwrap().param_type,
            "boolean"
        );
        assert_eq!(
            ep.params.iter().find(|p| p.name == "items").unwrap().param_type,
            "array"
        );
    }

    #[test]
    fn exotic_auth_mutual_tls_oidc_sigv4_client_creds_and_device_code() {
        let mtls_spec = r#"{
            "openapi": "3.1.0",
            "info": { "title": "mTLS API" },
            "servers": [{ "url": "https://mtls.example.com" }],
            "components": {
                "securitySchemes": {
                    "clientCert": { "type": "mutualTLS" }
                }
            },
            "paths": { "/ping": { "get": { "summary": "Ping" } } }
        }"#;
        let mtls = synthesize_from_openapi("02-mtls", "mtls.json", mtls_spec, PolicyMode::CleanRoom).unwrap();
        assert_eq!(
            mtls.target.auth,
            AuthFlow::MutualTls {
                cert_env_var: "CLI_02_MTLS_TLS_CERT".to_string(),
                key_env_var: "CLI_02_MTLS_TLS_KEY".to_string(),
            }
        );

        let oidc_spec = r#"{
            "openapi": "3.0.3",
            "info": { "title": "OIDC API" },
            "servers": [{ "url": "https://oidc.example.com" }],
            "components": {
                "securitySchemes": {
                    "oidc": {
                        "type": "openIdConnect",
                        "openIdConnectUrl": "https://idp.example.com/.well-known/openid-configuration"
                    }
                }
            },
            "paths": { "/me": { "get": { "summary": "Me" } } }
        }"#;
        let oidc = synthesize_from_openapi("oidc-cli", "oidc.json", oidc_spec, PolicyMode::CleanRoom).unwrap();
        assert_eq!(
            oidc.target.auth,
            AuthFlow::OAuth2Pkce {
                authorize_url: "https://idp.example.com/.well-known/openid-configuration".to_string(),
                token_url: "https://idp.example.com/.well-known/openid-configuration".to_string(),
                scopes: vec!["openid".to_string()],
            }
        );

        let sigv4_spec = r#"{
            "openapi": "3.0.0",
            "info": { "title": "AWS STS" },
            "servers": [{ "url": "https://sts.amazonaws.com" }],
            "components": {
                "securitySchemes": {
                    "hmac": {
                        "type": "apiKey",
                        "name": "Authorization",
                        "in": "header",
                        "x-amazon-apigateway-authtype": "awsSigv4"
                    }
                }
            },
            "paths": { "/": { "post": { "summary": "AssumeRole" } } }
        }"#;
        let sigv4 = synthesize_from_openapi("aws-sts", "sts.json", sigv4_spec, PolicyMode::CleanRoom).unwrap();
        assert!(matches!(
            sigv4.target.auth,
            AuthFlow::HmacSigning { ref algorithm, .. } if algorithm == "AWS4-HMAC-SHA256"
        ));

        let cc_spec = r#"{
            "openapi": "3.0.3",
            "info": { "title": "CC API" },
            "servers": [{ "url": "https://cc.example.com" }],
            "components": {
                "securitySchemes": {
                    "oauth": {
                        "type": "oauth2",
                        "flows": {
                            "clientCredentials": {
                                "tokenUrl": "https://cc.example.com/oauth/token",
                                "scopes": { "read:data": "Read", "write:data": "Write" }
                            }
                        }
                    }
                }
            },
            "paths": { "/data": { "get": { "summary": "Data" } } }
        }"#;
        let cc = synthesize_from_openapi("cc-cli", "cc.json", cc_spec, PolicyMode::CleanRoom).unwrap();
        assert_eq!(
            cc.target.auth,
            AuthFlow::OAuth2Pkce {
                authorize_url: String::new(),
                token_url: "https://cc.example.com/oauth/token".to_string(),
                scopes: vec!["read:data".to_string(), "write:data".to_string()],
            }
        );

        let dev_spec = r#"{
            "openapi": "3.1.0",
            "info": { "title": "Device API" },
            "servers": [{ "url": "https://dev.example.com" }],
            "components": {
                "securitySchemes": {
                    "oauth": {
                        "type": "oauth2",
                        "flows": {
                            "deviceAuthorization": {
                                "deviceAuthorizationUrl": "https://dev.example.com/oauth/device",
                                "tokenUrl": "https://dev.example.com/oauth/token",
                                "scopes": { "repo": "Repo" }
                            }
                        }
                    }
                }
            },
            "paths": { "/repos": { "get": { "summary": "Repos" } } }
        }"#;
        let dev = synthesize_from_openapi("dev-cli", "dev.json", dev_spec, PolicyMode::CleanRoom).unwrap();
        assert_eq!(
            dev.target.auth,
            AuthFlow::OAuth2DeviceCode {
                device_code_url: "https://dev.example.com/oauth/device".to_string(),
                token_url: "https://dev.example.com/oauth/token".to_string(),
                scopes: vec!["repo".to_string()],
            }
        );
    }

    #[test]
    fn har_skips_aborted_negative_status_and_clamps_negative_sizes() {
        let har = r#"{
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": { "method": "GET", "url": "https://api.tokenflow.test/v1/aborted", "headers": [], "headersSize": -1, "bodySize": -1 },
                        "response": { "status": -1, "headers": [], "headersSize": -1, "bodySize": -1, "content": { "size": -1, "mimeType": "application/json", "text": "" } }
                    },
                    {
                        "request": { "method": "GET", "url": "https://api.tokenflow.test/v1/tokens", "headers": [], "headersSize": -1, "bodySize": -1 },
                        "response": { "status": 200, "headers": [], "headersSize": -1, "bodySize": -1, "content": { "size": -1, "mimeType": "application/json", "text": "{\"ok\":true}" } }
                    }
                ]
            }
        }"#;
        let bundle = synthesize_from_har("tokenflow", "tokenflow.har", har, PolicyMode::CleanRoom).unwrap();
        assert_eq!(bundle.target.endpoints.len(), 1);
        assert_eq!(bundle.target.endpoints[0].path_template, "/v1/tokens");
    }

    #[test]
    fn graphql_introspection_json_synthesizes_queries_and_mutations() {
        let introspection = r#"{
            "data": {
                "__schema": {
                    "queryType": { "name": "Query" },
                    "mutationType": { "name": "Mutation" },
                    "types": [
                        {
                            "name": "Query",
                            "fields": [
                                {
                                    "name": "getUser",
                                    "description": "Fetch user by ID",
                                    "args": [
                                        { "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "Int" } } }
                                    ]
                                }
                            ]
                        },
                        {
                            "name": "Mutation",
                            "fields": [
                                {
                                    "name": "deleteUser",
                                    "args": [
                                        { "name": "id", "type": { "kind": "SCALAR", "name": "ID" } }
                                    ]
                                }
                            ]
                        }
                    ]
                }
            }
        }"#;
        let bundle = synthesize_from_openapi("gql-cli", "schema.json", introspection, PolicyMode::CleanRoom).unwrap();
        assert_eq!(bundle.target.endpoints.len(), 2);
        let q = bundle.target.endpoints.iter().find(|e| e.command_path == "query get-user").unwrap();
        assert_eq!(q.effects, Effects::ReadOnly);
        assert_eq!(q.params[0].param_type, "integer");
        assert!(q.params[0].required);
        let m = bundle.target.endpoints.iter().find(|e| e.command_path == "mutation delete-user").unwrap();
        assert!(m.destructive);
    }

    #[test]
    fn postman_v21_collection_recursively_extracts_folders_params_and_auth() {
        let postman = r#"{
            "info": {
                "name": "Bacen PIX API",
                "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
            },
            "variable": [
                { "key": "baseUrl", "value": "https://api.bacen.test" }
            ],
            "auth": {
                "type": "bearer"
            },
            "item": [
                {
                    "name": "Charges",
                    "item": [
                        {
                            "name": "Get Charge",
                            "request": {
                                "method": "GET",
                                "url": {
                                    "raw": "{{baseUrl}}/v2/cob/:txid?revisao=1",
                                    "query": [{ "key": "revisao", "value": "1" }],
                                    "variable": [{ "key": "txid", "value": "abc" }]
                                }
                            }
                        }
                    ]
                }
            ]
        }"#;
        let bundle = synthesize_from_openapi("bacen-cli", "bacen.json", postman, PolicyMode::CleanRoom).unwrap();
        assert_eq!(bundle.target.base_url, "https://api.bacen.test");
        assert!(matches!(bundle.target.auth, AuthFlow::BearerToken { .. }));
        assert_eq!(bundle.target.endpoints.len(), 1);
        let ep = &bundle.target.endpoints[0];
        assert_eq!(ep.command_path, "charges get-charge");
        assert_eq!(ep.path_template, "/v2/cob/{txid}");
        assert!(ep.params.iter().any(|p| p.name == "txid" && p.location == ParamLocation::Path));
        assert!(ep.params.iter().any(|p| p.name == "revisao" && p.location == ParamLocation::Query));
    }

    #[test]
    fn grpc_proto_with_and_without_google_api_http() {
        let pubsub_proto = r#"
syntax = "proto3";
package google.pubsub.v1;

message GetTopicRequest {
  string topic = 1;
}

service Publisher {
  option (google.api.default_host) = "pubsub.googleapis.com";
  rpc GetTopic(GetTopicRequest) returns (Topic) {
    option (google.api.http) = {
      get: "/v1/{topic=projects/*/topics/*}"
    };
  }
  rpc Publish(PublishRequest) returns (PublishResponse);
}
"#;
        let bundle = synthesize_from_proto("pubsub-cli", "pubsub.proto", pubsub_proto, PolicyMode::CleanRoom).unwrap();
        assert_eq!(bundle.target.base_url, "https://pubsub.googleapis.com");
        assert!(bundle.target.unknowns.is_empty());
        assert_eq!(bundle.target.endpoints.len(), 2);

        let get_topic = bundle.target.endpoints.iter().find(|e| e.command_path == "publisher get-topic").unwrap();
        assert_eq!(get_topic.method, "GET");
        assert_eq!(get_topic.path_template, "/v1/{topic}");
        assert!(get_topic.params.iter().any(|p| p.name == "topic" && p.location == ParamLocation::Path));

        let publish = bundle.target.endpoints.iter().find(|e| e.command_path == "publisher publish").unwrap();
        assert_eq!(publish.method, "POST");
        assert_eq!(publish.path_template, "/google.pubsub.v1.Publisher/Publish");
        assert_eq!(publish.media_type.as_deref(), Some("application/grpc"));
    }

    #[test]
    fn server_url_prefers_https_and_emits_unknown_when_servers_empty() {
        let http_then_https = r#"{
            "openapi": "3.0.3",
            "info": { "title": "AWS Lambda" },
            "servers": [
                { "url": "http://lambda.us-east-1.amazonaws.com" },
                { "url": "https://lambda.us-east-1.amazonaws.com" }
            ],
            "paths": { "/functions": { "get": { "summary": "List functions" } } }
        }"#;
        let b1 = synthesize_from_openapi("lambda-cli", "lambda.json", http_then_https, PolicyMode::CleanRoom).unwrap();
        assert_eq!(b1.target.base_url, "https://lambda.us-east-1.amazonaws.com");
        assert!(b1.target.unknowns.is_empty());

        let empty_servers = r#"{
            "openapi": "3.0.3",
            "info": { "title": "Ory Kratos" },
            "servers": [],
            "paths": { "/sessions": { "get": { "summary": "List sessions" } } }
        }"#;
        let b2 = synthesize_from_openapi("kratos-cli", "kratos.json", empty_servers, PolicyMode::CleanRoom).unwrap();
        assert_eq!(b2.target.base_url, "https://api.example.com");
        assert_eq!(b2.target.unknowns.len(), 1);
        assert_eq!(b2.target.unknowns[0].kind, "base_url");
        let b3 = synthesize_from_openapi_with_origin(
            "live-cli",
            "https://live.example.test/openapi.json",
            empty_servers,
            PolicyMode::CleanRoom,
            Some("https://live.example.test"),
        )
        .unwrap();
        assert_eq!(b3.target.base_url, "https://live.example.test");
        assert!(b3.target.unknowns.iter().all(|u| u.kind != "base_url"));
    }

    #[test]
    fn openapi_infers_form_urlencoded_password_login_and_array_query_flags() {
        let spec = include_str!("../../../fixtures/html-session/openapi.json");
        let bundle = synthesize_from_openapi_with_origin(
            "session-cli",
            "openapi.json",
            spec,
            PolicyMode::CleanRoom,
            Some("https://session.test"),
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "https://session.test");
        assert!(matches!(
            bundle.target.auth,
            AuthFlow::PasswordLogin {
                ref login_path,
                form_urlencoded: true,
                ..
            } if login_path == "/login"
        ));
        let rpc = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/rpc")
            .unwrap();
        assert!(rpc.params.iter().any(|p| p.name == "arg[]"
            && p.cli_flag == "--arg-list"
            && p.param_type == "string[]"));
    }

    #[test]
    fn openapi_multi_auth_extracts_primary_and_deduplicated_alternatives() {
        // Discord-style: OAuth2 + BotToken ApiKey
        let discord_spec = r#"{
            "openapi": "3.1.0",
            "info": { "title": "Discord" },
            "servers": [{ "url": "https://discord.com/api/v10" }],
            "components": {
                "securitySchemes": {
                    "OAuth2": {
                        "type": "oauth2",
                        "flows": {
                            "authorizationCode": {
                                "authorizationUrl": "https://discord.com/oauth2/authorize",
                                "tokenUrl": "https://discord.com/api/oauth2/token",
                                "scopes": { "identify": "Read user", "guilds": "Read guilds" }
                            }
                        }
                    },
                    "BotToken": {
                        "type": "apiKey",
                        "in": "header",
                        "name": "Authorization"
                    }
                }
            },
            "paths": { "/users/@me": { "get": { "summary": "Get current user" } } }
        }"#;
        let discord = synthesize_from_openapi("discord-cli", "discord.json", discord_spec, PolicyMode::CleanRoom).unwrap();
        assert!(matches!(discord.target.auth, AuthFlow::OAuth2Pkce { .. }));
        assert_eq!(discord.target.auth_alternatives.len(), 1);
        assert_eq!(
            discord.target.auth_alternatives[0],
            AuthFlow::ApiKey {
                placement: ParamLocation::Header,
                name: "Authorization".to_string(),
                env_var: "DISCORD_CLI_API_KEY".to_string(),
            }
        );

        // Adyen-style: Basic + ApiKey (plus duplicate ApiKey that must be deduplicated)
        let adyen_spec = r#"{
            "openapi": "3.0.3",
            "info": { "title": "Adyen Checkout" },
            "servers": [{ "url": "https://checkout-test.adyen.com/v71" }],
            "components": {
                "securitySchemes": {
                    "ApiKeyAuth": { "type": "apiKey", "in": "header", "name": "X-API-Key" },
                    "ApiKeyDup": { "type": "apiKey", "in": "header", "name": "x-api-key" },
                    "BasicAuth": { "type": "http", "scheme": "basic" }
                }
            },
            "paths": { "/payments": { "post": { "summary": "Create payment" } } }
        }"#;
        let adyen = synthesize_from_openapi("adyen-cli", "adyen.json", adyen_spec, PolicyMode::CleanRoom).unwrap();
        assert_eq!(
            adyen.target.auth,
            AuthFlow::BasicAuth {
                env_var: "ADYEN_CLI_BASIC_AUTH".to_string(),
            }
        );
        assert_eq!(adyen.target.auth_alternatives.len(), 1);
        assert_eq!(
            adyen.target.auth_alternatives[0],
            AuthFlow::ApiKey {
                placement: ParamLocation::Header,
                name: "X-API-Key".to_string(),
                env_var: "ADYEN_CLI_API_KEY".to_string(),
            }
        );

        // Airflow-style: OIDC + Basic
        let airflow_spec = r#"{
            "openapi": "3.0.3",
            "info": { "title": "Airflow" },
            "servers": [{ "url": "https://airflow.example.com/api/v1" }],
            "components": {
                "securitySchemes": {
                    "OIDC": {
                        "type": "openIdConnect",
                        "openIdConnectUrl": "https://auth.example.com/.well-known/openid-configuration"
                    },
                    "Basic": { "type": "http", "scheme": "basic" }
                }
            },
            "paths": { "/dags": { "get": { "summary": "List DAGs" } } }
        }"#;
        let airflow = synthesize_from_openapi("airflow-cli", "airflow.json", airflow_spec, PolicyMode::CleanRoom).unwrap();
        assert!(matches!(airflow.target.auth, AuthFlow::OAuth2Pkce { .. }));
        assert_eq!(
            airflow.target.auth_alternatives,
            vec![AuthFlow::BasicAuth {
                env_var: "AIRFLOW_CLI_BASIC_AUTH".to_string(),
            }]
        );
    }

    #[test]
    fn synthesizes_asyncapi_2x_json_with_ws_channels_and_multiauth() {
        let spec = r#"{
            "asyncapi": "2.6.0",
            "info": { "title": "Realtime Market Feed", "version": "2.1.0" },
            "servers": {
                "production": {
                    "url": "wss://stream.market.example.com/v2",
                    "protocol": "wss",
                    "security": [{ "bearerJwt": [] }, { "apiKeyHeader": [] }]
                }
            },
            "components": {
                "securitySchemes": {
                    "bearerJwt": { "type": "http", "scheme": "bearer" },
                    "apiKeyHeader": { "type": "httpApiKey", "name": "X-Stream-Key", "in": "header" },
                    "clientCert": { "type": "X509" }
                }
            },
            "channels": {
                "tickers/{symbol}": {
                    "parameters": {
                        "symbol": { "description": "Market ticker symbol", "schema": { "type": "string" } }
                    },
                    "subscribe": {
                        "summary": "Receive live ticker ticks"
                    },
                    "publish": {
                        "summary": "Submit order command",
                        "message": {
                            "payload": {
                                "type": "object",
                                "required": ["side"],
                                "properties": {
                                    "side": { "type": "string", "description": "buy or sell" },
                                    "qty": { "type": "number" }
                                }
                            }
                        }
                    }
                }
            }
        }"#;

        let bundle = synthesize_from_asyncapi("market-cli", "market.asyncapi.json", spec, PolicyMode::CleanRoom).unwrap();
        assert_eq!(bundle.target.version, "2.1.0");
        assert_eq!(bundle.target.base_url, "wss://stream.market.example.com/v2");
        assert!(matches!(bundle.target.auth, AuthFlow::BearerToken { .. }));
        assert_eq!(bundle.target.auth_alternatives.len(), 2);
        assert!(matches!(bundle.target.auth_alternatives[0], AuthFlow::ApiKey { .. }));
        assert!(matches!(bundle.target.auth_alternatives[1], AuthFlow::MutualTls { .. }));
        assert_eq!(bundle.target.endpoints.len(), 2);

        let sub = bundle.target.endpoints.iter().find(|e| e.command_path == "tickers subscribe").unwrap();
        assert_eq!(sub.method, "WS");
        assert_eq!(sub.output_kind, OutputKind::Stream);
        assert_eq!(sub.path_template, "/tickers/{symbol}");
        assert!(sub.params.iter().any(|p| p.name == "symbol" && p.location == ParamLocation::Path));

        let pub_ep = bundle.target.endpoints.iter().find(|e| e.command_path == "tickers publish").unwrap();
        assert_eq!(pub_ep.method, "WS");
        assert!(pub_ep.params.iter().any(|p| p.name == "side" && p.location == ParamLocation::Body && p.required));
        assert!(pub_ep.params.iter().any(|p| p.name == "qty" && p.location == ParamLocation::Body));

        let clispec = compile_target_to_clispec(&bundle.target);
        let report = validate_clispec(&clispec);
        assert!(report.valid, "clispec findings: {:?}", report.findings);
        assert_eq!(report.score, 100);
    }

    #[test]
    fn synthesizes_asyncapi_3_yaml_and_classifies_in_inspect_path() {
        let yaml = r#"
asyncapi: "3.0.0"
info:
  title: Fleet Events API
  version: "3.0.1"
servers:
  prod:
    host: events.fleet.example.com
    pathname: /sse
    protocol: sse
    security:
      - $ref: '#/components/securitySchemes/saslScram'
components:
  securitySchemes:
    saslScram:
      type: scramSha256
    oauth:
      type: oauth2
      flows:
        authorizationCode:
          authorizationUrl: https://auth.fleet.example.com/authorize
          tokenUrl: https://auth.fleet.example.com/token
          availableScopes:
            events:read: Read events
channels:
  vehicleAlerts:
    address: vehicles/{vehicleId}/alerts
    parameters:
      vehicleId:
        description: Vehicle identifier
operations:
  receiveAlerts:
    action: receive
    channel:
      $ref: '#/channels/vehicleAlerts'
    summary: Stream vehicle alert events
  sendAlert:
    action: send
    channel:
      $ref: '#/channels/vehicleAlerts'
    summary: Dispatch a vehicle alert
"#;

        let bundle = synthesize_from_asyncapi("fleet-cli", "fleet.yaml", yaml, PolicyMode::CleanRoom).unwrap();
        assert_eq!(bundle.target.version, "3.0.1");
        assert_eq!(bundle.target.base_url, "https://events.fleet.example.com/sse");
        assert!(matches!(bundle.target.auth, AuthFlow::BasicAuth { .. }));
        assert_eq!(bundle.target.auth_alternatives.len(), 1);
        assert!(matches!(bundle.target.auth_alternatives[0], AuthFlow::OAuth2Pkce { .. }));
        assert_eq!(bundle.target.endpoints.len(), 2);

        let recv = bundle.target.endpoints.iter().find(|e| e.command_path == "vehicles alerts receive").unwrap();
        assert_eq!(recv.method, "SSE");
        assert_eq!(recv.output_kind, OutputKind::Stream);
        assert_eq!(recv.media_type.as_deref(), Some("text/event-stream"));
        assert!(recv.params.iter().any(|p| p.name == "vehicleId" && p.location == ParamLocation::Path));

        // Verify inspect_path classifies AsyncAPI YAML as "asyncapi".
        let tmp_path = std::env::temp_dir().join("cli_anything_test_asyncapi3.yaml");
        std::fs::write(&tmp_path, yaml).unwrap();
        let summary = inspect_path(&tmp_path, PolicyMode::CleanRoom).unwrap();
        let _ = std::fs::remove_file(&tmp_path);
        assert_eq!(summary.format, "asyncapi");
        assert_eq!(summary.discovered_endpoints, 2);

        let clispec = compile_target_to_clispec(&bundle.target);
        let report = validate_clispec(&clispec);
        assert!(report.valid, "clispec findings: {:?}", report.findings);
        assert_eq!(report.score, 100);
    }

    #[test]
    fn synthesizes_wsdl_1_1_soap_xml_and_classifies_wsdl_and_xml_files() {
        let wsdl = r#"<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions name="WeatherService"
    targetNamespace="http://example.com/weather"
    xmlns:tns="http://example.com/weather"
    xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
    xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <wsdl:message name="GetForecastRequest">
    <wsdl:part name="city" type="xsd:string"/>
    <wsdl:part name="days" type="xsd:int"/>
  </wsdl:message>
  <wsdl:message name="GetForecastResponse">
    <wsdl:part name="summary" type="xsd:string"/>
  </wsdl:message>
  <wsdl:portType name="WeatherPortType">
    <wsdl:operation name="GetForecast">
      <wsdl:input message="tns:GetForecastRequest"/>
      <wsdl:output message="tns:GetForecastResponse"/>
    </wsdl:operation>
    <wsdl:operation name="ClearCache"/>
  </wsdl:portType>
  <wsdl:binding name="WeatherSoapBinding" type="tns:WeatherPortType">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="GetForecast">
      <soap:operation soapAction="http://example.com/weather/GetForecast"/>
    </wsdl:operation>
    <wsdl:operation name="ClearCache">
      <soap:operation soapAction="http://example.com/weather/ClearCache"/>
    </wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="WeatherService">
    <wsdl:port name="WeatherSoapPort" binding="tns:WeatherSoapBinding">
      <soap:address location="https://soap.example.com/ws/WeatherService"/>
    </wsdl:port>
  </wsdl:service>
</wsdl:definitions>"#;

        assert!(is_wsdl_document(wsdl));
        let bundle = synthesize_from_wsdl("weather-cli", "weather.wsdl", wsdl, PolicyMode::CleanRoom).unwrap();
        assert_eq!(bundle.target.base_url, "https://soap.example.com/ws/WeatherService");
        assert!(bundle.target.unknowns.is_empty());
        assert_eq!(bundle.target.endpoints.len(), 2);

        let get_forecast = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "weather-service get-forecast")
            .unwrap();
        assert_eq!(get_forecast.method, "POST");
        assert_eq!(get_forecast.media_type.as_deref(), Some("text/xml"));
        assert_eq!(
            get_forecast.static_headers,
            vec![("SOAPAction".to_string(), "http://example.com/weather/GetForecast".to_string())]
        );
        assert!(get_forecast.params.iter().any(|p| p.name == "SOAPAction" && p.location == ParamLocation::Header && p.cli_flag == "--soap-action"));
        assert!(get_forecast.params.iter().any(|p| p.name == "city" && p.location == ParamLocation::Body));
        assert!(get_forecast.params.iter().any(|p| p.name == "days" && p.location == ParamLocation::Body && p.param_type == "integer"));

        // Verify inspect_path classifies both `.wsdl` and `.xml` WSDL files as `"wsdl-soap"`.
        let tmp_wsdl = std::env::temp_dir().join("cli_anything_test_weather.wsdl");
        let tmp_xml = std::env::temp_dir().join("cli_anything_test_weather_wsdl.xml");
        std::fs::write(&tmp_wsdl, wsdl).unwrap();
        std::fs::write(&tmp_xml, wsdl).unwrap();
        let s1 = inspect_path(&tmp_wsdl, PolicyMode::CleanRoom).unwrap();
        let s2 = inspect_path(&tmp_xml, PolicyMode::CleanRoom).unwrap();
        let _ = std::fs::remove_file(&tmp_wsdl);
        let _ = std::fs::remove_file(&tmp_xml);
        assert_eq!(s1.format, "wsdl-soap");
        assert_eq!(s1.detected_kind, TargetKind::Spec);
        assert_eq!(s2.format, "wsdl-soap");
        assert_eq!(s2.detected_kind, TargetKind::Spec);

        let clispec = compile_target_to_clispec(&bundle.target);
        let report = validate_clispec(&clispec);
        assert!(report.valid, "clispec findings: {:?}", report.findings);
        assert_eq!(report.score, 100);
    }

    #[test]
    fn classifies_and_enforces_policy_for_package_formats_and_magic() {
        assert_eq!(classify_input("app.deb"), (TargetKind::Desktop, "deb-package"));
        assert_eq!(classify_input("app.rpm"), (TargetKind::Desktop, "rpm-package"));
        assert_eq!(classify_input("MyApp.AppImage"), (TargetKind::Desktop, "appimage-package"));
        assert_eq!(classify_input("MyApp.dmg"), (TargetKind::Desktop, "dmg-package"));
        assert_eq!(classify_input("service.wsdl"), (TargetKind::Spec, "wsdl-soap"));

        for pkg in ["deb-package", "rpm-package", "appimage-package", "dmg-package"] {
            assert_eq!(enforce_policy(pkg, PolicyMode::CleanRoom).unwrap_err().kind, ErrorKind::PolicyDenied);
            assert!(enforce_policy(pkg, PolicyMode::AuthorizedDeep).is_ok());
        }
        assert!(enforce_policy("wsdl-soap", PolicyMode::CleanRoom).is_ok());

        let mut appimage_bytes = b"\x7fELF\x02\x01\x01\x00".to_vec();
        appimage_bytes.extend_from_slice(&[0u8; 32]);
        appimage_bytes.extend_from_slice(b"hsqs");
        assert!(is_appimage_magic(&appimage_bytes));

        let mut dmg_bytes = vec![0u8; 512];
        dmg_bytes[0..4].copy_from_slice(b"koly");
        assert!(is_dmg_magic(&dmg_bytes));

        assert!(is_deb_magic(b"!<arch>\ndebian-binary   "));
        assert!(is_rpm_magic(b"\xed\xab\xee\xdb\x03\x00"));
    }

    #[test]
    fn yaml_multiline_plain_scalar_in_info_description_synthesizes_paths() {
        let yaml = r#"openapi: 3.0.0
info:
  title: OpenAI API
  description: The OpenAI REST API. Please see https://platform.openai.com/docs/api-reference
    for more details.
  version: 2.3.0
servers:
  - url: https://api.openai.com/v1
tags:
  - First line of a wrapped tag
    continuation line
paths:
  /models:
    get:
      operationId: listModels
      summary: Lists the currently available models
      responses:
        '200':
          description: OK
  /chat/completions:
    post:
      operationId: createChatCompletion
      summary: Creates a model response for the given chat conversation
      responses:
        '200':
          description: OK
"#;
        let parsed = parse_yaml_to_json(yaml).expect("parse YAML with multiline plain scalar");
        assert_eq!(
            parsed["info"]["description"].as_str(),
            Some("The OpenAI REST API. Please see https://platform.openai.com/docs/api-reference for more details.")
        );
        assert_eq!(
            parsed["tags"][0].as_str(),
            Some("First line of a wrapped tag continuation line")
        );

        let bundle = synthesize_from_openapi("openai", "openapi.yaml", yaml, PolicyMode::CleanRoom)
            .expect("synthesize_from_openapi must succeed through paths:");
        assert_eq!(bundle.target.endpoints.len(), 2);
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.path_template == "/models")
        );
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.path_template == "/chat/completions" && e.method == "POST")
        );
    }

    #[test]
    fn extracts_ssr_next_data_and_json_ld_listing_payloads() {
        let edge = include_str!("../../../fixtures/sg-rentals/edgeprop-condo.html");
        let next = extract_ssr_page_json(edge).unwrap();
        assert_eq!(next.kind, "next_data");
        assert!(next.query_keys.iter().any(|k| k == "keyword"));
        assert_eq!(next.payload["items"][0]["title"], "Sea view condo");

        let era = include_str!("../../../fixtures/sg-rentals/era-rent.html");
        let ld = extract_ssr_page_json(era).unwrap();
        assert_eq!(ld.kind, "rsc");
        assert_eq!(ld.payload["items"][0]["name"], "Sea view apartment");
        assert_eq!(
            ld.payload["items"][0]["images"][0],
            "https://cdn.era.com.sg/sea-view.jpg"
        );
        assert!(ld.query_keys.iter().any(|k| k == "listingType" || k == "keyword"));
    }

    #[test]
    fn har_html_ssr_pages_infer_listing_output_fields() {
        let har = include_str!("../../../fixtures/sg-rentals/edgeprop-condo.har");
        let bundle = synthesize_from_har("edgeprop", "edgeprop-condo.har", har, PolicyMode::CleanRoom)
            .unwrap();
        let ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/condo-apartment-for-rent")
            .unwrap();
        assert!(ep.params.iter().any(|p| p.cli_flag == "--keyword"));
        assert!(ep.output_fields.iter().any(|f| f.name == "title"));
        assert_eq!(ep.cardinality, Some(Cardinality::Unbounded));
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.command_path.ends_with(" get")),
            "HAR listing URLs must infer a detail get command"
        );

        let era_har = include_str!("../../../fixtures/sg-rentals/era-rent.har");
        let era = synthesize_from_har("era", "era-rent.har", era_har, PolicyMode::CleanRoom).unwrap();
        let era_ep = era
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/property-for-rent")
            .unwrap();
        assert!(era_ep.output_fields.iter().any(|f| f.name == "url" || f.name == "name"));
        assert!(
            era.target
                .endpoints
                .iter()
                .any(|e| e.command_path == "listing get"),
            "ERA HAR listing URLs must infer listing get"
        );
    }

    #[test]
    fn har_bot_challenge_captures_return_bot_challenge_required() {
        for (name, har) in [
            (
                "propertyguru-challenge.har",
                include_str!("../../../fixtures/sg-rentals/propertyguru-challenge.har"),
            ),
            (
                "srx-challenge.har",
                include_str!("../../../fixtures/sg-rentals/srx-challenge.har"),
            ),
        ] {
            let err = synthesize_from_har("blocked", name, har, PolicyMode::CleanRoom).unwrap_err();
            assert_eq!(err.kind, ErrorKind::BotChallengeRequired, "{name}");
        }
    }
}



