use crate::safefile::atomic_write_checked;
use cli_anything_codegen::{GeneratedArtifacts, enrich_clispec_in_place, generate_workspace_artifacts};
use cli_anything_evidence::{ErrorKind, EvidenceLedger, ToolError, sha256_hex};
use cli_anything_inspect::desktop::{
    synthesize_from_appimage_bytes, synthesize_from_asar_bytes, synthesize_from_deb_bytes,
    synthesize_from_dmg_bytes, synthesize_from_jvm_archive_bytes, synthesize_from_macos_app_dir,
    synthesize_from_macos_app_zip_bytes, synthesize_from_macos_pkg_bytes,
    synthesize_from_rpm_bytes, synthesize_from_tar_gz_bytes,
};
use cli_anything_inspect::{
    SynthesisBundle, WebFrontendOptions, classify_input, detect_native_binary_format,
    enforce_policy, synthesize_from_apk_bytes, synthesize_from_asyncapi, synthesize_from_dbus_xml,
    synthesize_from_graphql_sdl, synthesize_from_har, synthesize_from_ipa_bytes,
    synthesize_from_native_binary_bytes, synthesize_from_openapi, synthesize_from_proto,
    synthesize_from_sdef_xml, synthesize_from_web_url, synthesize_from_wsdl,
};
use cli_anything_ir::{
    AuthFlow, PolicyMode, TargetKind, TargetSpec, WireBody, WireExchange,
    compile_target_to_clispec, validate_clispec,
};
use cli_anything_wire::{
    CaptureProxy, CassetteCaseMeta, CassetteLockfile, Redactor, capture_cdp_websocket,
    generate_dev_ca, parse_cdp_events, parse_pcap_bytes, scan_for_unredacted_secrets,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// Persisted workspace metadata written to `<ws>/cli-anything.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    pub schema_version: u32,
    pub cli_name: String,
    pub version: String,
    pub policy: PolicyMode,
    pub target_kind: TargetKind,
    pub base_url: String,
    pub source_input: String,
    pub source_format: String,
}

/// Summary returned by [`synthesize_workspace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizeResult {
    pub workspace_dir: PathBuf,
    pub cli_name: String,
    pub endpoints: usize,
    pub cassettes_written: usize,
    pub redactions: usize,
    pub evidence_count: usize,
    pub unknowns: usize,
    pub clispec_score: u8,
}

/// Single coverage or verification obligation recorded in `obligations.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObligationItem {
    pub id: String,
    pub kind: String,
    pub status: String,
    pub detail: String,
}

/// Aggregated report returned by [`workspace_obligations`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObligationsReport {
    pub all_satisfied: bool,
    pub pending_count: usize,
    pub items: Vec<ObligationItem>,
}

/// On-disk TOML container for `<ws>/obligations.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ObligationsFile {
    pub schema_version: u32,
    #[serde(default)]
    pub items: Vec<ObligationItem>,
}

/// Writes `bytes` atomically via TOCTOU-checked sibling temp file and rename so concurrent
/// readers never observe partially written workspace state.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ToolError> {
    atomic_write_checked(path, bytes, false)
}

/// Validates that a CLI name is safe for crate/path generation (no traversal or spaces).
fn validate_cli_name(cli_name: &str) -> Result<(), ToolError> {
    let valid = !cli_name.is_empty()
        && cli_name.len() <= 64
        && cli_name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && cli_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !valid {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("invalid cli_name '{cli_name}'"),
        )
        .with_hint(
            "Use 1..=64 ASCII alphanumeric characters, '-' or '_', starting with an alphanumeric character",
        ));
    }
    Ok(())
}

/// Inspects/synthesizes a HAR 1.2 capture, OpenAPI JSON spec, GraphQL SDL, live `http(s)://`
/// web URL, Android APK, Electron `.asar`, macOS `.sdef` / `.app.zip`, or Linux D-Bus XML into
/// a deterministic, tamper-evident `.cli-anything` workspace layout, verifying zero unredacted
/// secrets before any artifact hits disk.
pub fn synthesize_workspace(
    input_path: &Path,
    cli_name: &str,
    out_dir: &Path,
    policy: PolicyMode,
) -> Result<SynthesizeResult, ToolError> {
    synthesize_workspace_with_web_options(
        input_path,
        cli_name,
        out_dir,
        policy,
        &WebFrontendOptions::default(),
    )
}

const MAX_BINARY_INPUT_BYTES: usize = 512 * 1024 * 1024;
const MAX_TEXT_INPUT_BYTES: usize = 64 * 1024 * 1024;

fn read_synthesis_bytes(path: &Path, label: &str) -> Result<Vec<u8>, ToolError> {
    crate::safefile::read_input_bounded(path, MAX_BINARY_INPUT_BYTES).map_err(|e| {
        let kind = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Usage
        };
        ToolError::new(kind, format!("cannot read {label} '{}': {e}", path.display()))
    })
}

fn read_synthesis_text(path: &Path, label: &str) -> Result<String, ToolError> {
    let bytes = crate::safefile::read_input_bounded(path, MAX_TEXT_INPUT_BYTES).map_err(|e| {
        let kind = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Usage
        };
        ToolError::new(kind, format!("cannot read {label} '{}': {e}", path.display()))
    })?;
    String::from_utf8(bytes).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("{label} '{}' is not valid UTF-8: {e}", path.display()),
        )
    })
}

/// Variant of [`synthesize_workspace`] with crawl options for a live `http(s)://` web URL.
pub fn synthesize_workspace_with_web_options(
    input_path: &Path,
    cli_name: &str,
    out_dir: &Path,
    policy: PolicyMode,
    web: &WebFrontendOptions,
) -> Result<SynthesizeResult, ToolError> {
    validate_cli_name(cli_name)?;

    let input_str = input_path.to_string_lossy();
    let (_kind, format) = classify_input(&input_str);
    enforce_policy(format, policy)?;

    // Store only the input file basename (or canonical URL for live web inputs) in provenance
    // so workspace artifacts remain machine-independent and never leak local filesystem paths.
    let source_name = if format == "live-web-url" {
        input_str.to_string()
    } else {
        input_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("input")
            .to_string()
    };

    let (bundle, resolved_format): (SynthesisBundle, &str) = match format {
        "live-web-url" => {
            (
                synthesize_from_web_url(cli_name, &input_str, web, policy)?,
                "live-web-url",
            )
        }
        "android-apk" => {
            let bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            (
                synthesize_from_apk_bytes(cli_name, &source_name, &bytes, policy)?,
                "android-apk",
            )
        }
        "ios-bundle"
            if input_path.is_dir()
                && (input_path.join("Contents/Info.plist").exists()
                    || input_path.join("Contents/MacOS").exists()) =>
        {
            (
                synthesize_from_macos_app_dir(cli_name, input_path, policy)?,
                "macos-app-dir",
            )
        }
        "ios-bundle" => {
            let bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            (
                synthesize_from_ipa_bytes(cli_name, &source_name, &bytes, policy)?,
                "ios-bundle",
            )
        }
        "electron-asar" => {
            let bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            (
                synthesize_from_asar_bytes(cli_name, &source_name, &bytes, policy)?,
                "electron-asar",
            )
        }
        "macos-app-zip" => {
            let bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            (
                synthesize_from_macos_app_zip_bytes(cli_name, &source_name, &bytes, policy)?,
                "macos-app-zip",
            )
        }
        "tar-gz-archive" => {
            let bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            (
                synthesize_from_tar_gz_bytes(cli_name, &source_name, &bytes, policy)?,
                "tar-gz-archive",
            )
        }
        "jvm-archive" => {
            let bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            (
                synthesize_from_jvm_archive_bytes(cli_name, &source_name, &bytes, policy)?,
                "jvm-archive",
            )
        }
        "sdef-xml" => {
            let raw = read_synthesis_text(input_path, "synthesis input")?;
            (
                synthesize_from_sdef_xml(cli_name, &source_name, &raw, policy)?,
                "sdef-xml",
            )
        }
        "dbus-xml" => {
            let raw = read_synthesis_text(input_path, "synthesis input")?;
            (
                synthesize_from_dbus_xml(cli_name, &source_name, &raw, policy)?,
                "dbus-xml",
            )
        }
        "graphql-sdl" => {
            let raw = read_synthesis_text(input_path, "synthesis input")?;
            (
                synthesize_from_graphql_sdl(
                    cli_name,
                    &source_name,
                    &raw,
                    "https://api.example.com/graphql",
                    policy,
                )?,
                "graphql-sdl",
            )
        }
        "grpc-proto" => {
            let raw = read_synthesis_text(input_path, "synthesis input")?;
            (
                synthesize_from_proto(cli_name, &source_name, &raw, policy)?,
                "grpc-proto",
            )
        }
        "har-1.2" => {
            let raw = read_synthesis_text(input_path, "synthesis input")?;
            (
                synthesize_from_har(cli_name, &source_name, &raw, policy)?,
                "har-1.2",
            )
        }
        "openapi-or-json" => {
            let raw = read_synthesis_text(input_path, "synthesis input")?;
            (
                synthesize_from_openapi(cli_name, &source_name, &raw, policy)?,
                "openapi-3",
            )
        }
        "asyncapi" => {
            let raw = read_synthesis_text(input_path, "synthesis input")?;
            (
                synthesize_from_asyncapi(cli_name, &source_name, &raw, policy)?,
                "asyncapi",
            )
        }
        "wsdl-soap" => {
            let raw = read_synthesis_text(input_path, "synthesis input")?;
            (
                synthesize_from_wsdl(cli_name, &source_name, &raw, policy)?,
                "wsdl-soap",
            )
        }
        "deb-package" => {
            if policy != PolicyMode::AuthorizedDeep {
                return Err(ToolError::new(
                    ErrorKind::PolicyDenied,
                    "format 'deb-package' requires --policy authorized-deep",
                )
                .with_hint("Pass --policy authorized-deep for authorized local package inspection"));
            }
            let bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            (
                synthesize_from_deb_bytes(cli_name, &source_name, &bytes, policy)?,
                "deb-package",
            )
        }
        "rpm-package" => {
            if policy != PolicyMode::AuthorizedDeep {
                return Err(ToolError::new(
                    ErrorKind::PolicyDenied,
                    "format 'rpm-package' requires --policy authorized-deep",
                )
                .with_hint("Pass --policy authorized-deep for authorized local package inspection"));
            }
            let bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            (
                synthesize_from_rpm_bytes(cli_name, &source_name, &bytes, policy)?,
                "rpm-package",
            )
        }
        "macos-pkg" => {
            if policy != PolicyMode::AuthorizedDeep {
                return Err(ToolError::new(
                    ErrorKind::PolicyDenied,
                    "format 'macos-pkg' requires --policy authorized-deep",
                )
                .with_hint("Pass --policy authorized-deep for authorized local package inspection"));
            }
            let bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            (
                synthesize_from_macos_pkg_bytes(cli_name, &source_name, &bytes, policy)?,
                "macos-pkg",
            )
        }
        "appimage-package" => {
            if policy != PolicyMode::AuthorizedDeep {
                return Err(ToolError::new(
                    ErrorKind::PolicyDenied,
                    "format 'appimage-package' requires --policy authorized-deep",
                )
                .with_hint("Pass --policy authorized-deep for authorized local package inspection"));
            }
            let bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            (
                synthesize_from_appimage_bytes(cli_name, &source_name, &bytes, policy)?,
                "appimage-package",
            )
        }
        "dmg-package" => {
            if policy != PolicyMode::AuthorizedDeep {
                return Err(ToolError::new(
                    ErrorKind::PolicyDenied,
                    "format 'dmg-package' requires --policy authorized-deep",
                )
                .with_hint("Pass --policy authorized-deep for authorized local package inspection"));
            }
            let bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            (
                synthesize_from_dmg_bytes(cli_name, &source_name, &bytes, policy)?,
                "dmg-package",
            )
        }
        "local-path" => {
            let raw_bytes = read_synthesis_bytes(input_path, "synthesis input")?;
            let bytes = match cli_anything_inspect::desktop::maybe_decompress_single_stream(
                &source_name,
                &raw_bytes,
            )? {
                Some(decompressed) => decompressed,
                None => raw_bytes,
            };
            if let Some(native_fmt) = detect_native_binary_format(&bytes) {
                enforce_policy("native-binary", policy)?;
                let resolved = match native_fmt {
                    "elf" => "native-elf",
                    "pe" => "native-pe",
                    "macho" => "native-macho",
                    _ => "native-binary",
                };
                (
                    synthesize_from_native_binary_bytes(cli_name, &source_name, &bytes, policy)?,
                    resolved,
                )
            } else {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!(
                        "format '{format}' is not yet supported for workspace synthesis; supply a https:// URL, .har, OpenAPI/AsyncAPI .json/.yaml, WSDL .wsdl/.xml, .graphql/.gql, .apk, .ipa, .asar, .sdef, D-Bus .xml, macOS .app.zip/.dmg, .deb/.rpm/.AppImage, or native ELF/PE/Mach-O binary"
                    ),
                )
                .with_hint("Use 'cli-anything inspect' for static JS bundles or pass a live https:// URL, HAR 1.2, OpenAPI/AsyncAPI, WSDL/SOAP, GraphQL SDL, .apk, .ipa, .asar, .sdef/.app.zip/.dmg, .deb/.rpm/.AppImage, D-Bus .xml, or native ELF/PE/Mach-O binary input"));
            }
        }
        _ => {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!(
                    "format '{format}' is not yet supported for workspace synthesis; supply a https:// URL, .har, OpenAPI/AsyncAPI .json/.yaml, WSDL .wsdl/.xml, .graphql/.gql, .apk, .ipa, .asar, .sdef, D-Bus .xml, macOS .app.zip/.dmg, .deb/.rpm/.AppImage, or native ELF/PE/Mach-O binary"
                ),
            )
            .with_hint("Use 'cli-anything inspect' for static JS bundles or pass a live https:// URL, HAR 1.2, OpenAPI/AsyncAPI, WSDL/SOAP, GraphQL SDL, .apk, .ipa, .asar, .sdef/.app.zip/.dmg, .deb/.rpm/.AppImage, D-Bus .xml, or native ELF/PE/Mach-O binary input"));
        }
    };

    persist_workspace_bundle(
        bundle,
        cli_name,
        out_dir,
        policy,
        source_name,
        resolved_format,
    )
}

/// Parses a classic PCAP or PCAPNG capture via [`cli_anything_wire::parse_pcap_bytes`],
/// scrubs all secrets in memory, synthesizes a canonical `TargetSpec` + `clispec` v0.3,
/// and persists a complete `.cli-anything` workspace.
pub fn import_pcap_to_workspace(
    pcap_path: &Path,
    cli_name: &str,
    out_dir: &Path,
) -> Result<SynthesizeResult, ToolError> {
    validate_cli_name(cli_name)?;

    let bytes = read_synthesis_bytes(pcap_path, "PCAP input")?;

    let source_name = pcap_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("capture.pcap")
        .to_string();

    let mut exchanges = parse_pcap_bytes(&source_name, &bytes)?;
    if exchanges.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("no HTTP exchanges extracted from PCAP '{source_name}'"),
        ));
    }

    let mut redactor = Redactor::new();
    for ex in &mut exchanges {
        redactor.scrub_exchange(ex);
    }

    let synthetic_har = exchanges_to_har_json(&exchanges)?;
    let mut bundle = synthesize_from_har(cli_name, &source_name, &synthetic_har, PolicyMode::CleanRoom)?;
    bundle.scrubbed_exchanges = exchanges;

    persist_workspace_bundle(
        bundle,
        cli_name,
        out_dir,
        PolicyMode::CleanRoom,
        source_name,
        "pcap",
    )
}

/// Parses a Chrome DevTools Protocol (CDP) NDJSON capture via [`cli_anything_wire::parse_cdp_events`],
/// ensures all secrets are scrubbed in memory, synthesizes a canonical `TargetSpec` + `clispec` v0.3,
/// and persists a complete `.cli-anything` workspace.
pub fn import_cdp_log_to_workspace(
    cdp_path: &Path,
    cli_name: &str,
    out_dir: &Path,
) -> Result<SynthesizeResult, ToolError> {
    validate_cli_name(cli_name)?;

    let raw = read_synthesis_text(cdp_path, "CDP NDJSON input")?;

    let source_name = cdp_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("capture.cdp.ndjson")
        .to_string();

    let exchanges = parse_cdp_events(&source_name, &raw)?;
    if exchanges.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("no HTTP/WebSocket exchanges extracted from CDP NDJSON '{source_name}'"),
        ));
    }

    let synthetic_har = exchanges_to_har_json(&exchanges)?;
    let mut bundle =
        synthesize_from_har(cli_name, &source_name, &synthetic_har, PolicyMode::CleanRoom)?;
    bundle.scrubbed_exchanges = exchanges;

    persist_workspace_bundle(
        bundle,
        cli_name,
        out_dir,
        PolicyMode::CleanRoom,
        source_name,
        "cdp-ndjson",
    )
}

/// Connects to a live Chrome DevTools Protocol (CDP) WebSocket URL via
/// [`cli_anything_wire::capture_cdp_websocket`], scrubs all secrets in memory,
/// synthesizes a canonical `TargetSpec` + `clispec` v0.3, and persists a complete
/// `.cli-anything` workspace.
pub fn capture_browser_cdp_session(
    ws_url: &str,
    max_events: usize,
    timeout_ms: u64,
    cli_name: &str,
    out_dir: &Path,
) -> Result<SynthesizeResult, ToolError> {
    validate_cli_name(cli_name)?;

    let mut exchanges = capture_cdp_websocket(ws_url, max_events, timeout_ms)?;
    if exchanges.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("no HTTP/WebSocket exchanges captured from live CDP WebSocket '{ws_url}'"),
        ));
    }

    let mut redactor = Redactor::new();
    for ex in &mut exchanges {
        redactor.scrub_exchange(ex);
    }

    let synthetic_har = exchanges_to_har_json(&exchanges)?;
    let mut bundle =
        synthesize_from_har(cli_name, "cdp-live", &synthetic_har, PolicyMode::CleanRoom)?;
    bundle.scrubbed_exchanges = exchanges;

    persist_workspace_bundle(
        bundle,
        cli_name,
        out_dir,
        PolicyMode::CleanRoom,
        "cdp-live".to_string(),
        "cdp-live",
    )
}

/// Generates a local development Certificate Authority via [`cli_anything_wire::generate_dev_ca`]
/// and persists `state/dev-ca.crt` and `0o600` `state/dev-ca.key` atomically under `ws_dir`.
///
/// Returns the path to `state/dev-ca.crt`.
pub fn generate_workspace_dev_ca(ws_dir: &Path, common_name: &str) -> Result<PathBuf, ToolError> {
    let ca = generate_dev_ca(common_name)?;
    let cert_path = ws_dir.join("state/dev-ca.crt");
    let key_path = ws_dir.join("state/dev-ca.key");
    atomic_write_checked(&cert_path, ca.ca_cert_pem.as_bytes(), false)?;
    atomic_write_checked(&key_path, ca.ca_key_pem.as_bytes(), true)?;
    Ok(cert_path)
}

/// Default bounded timeout for [`capture_proxy_session`] while waiting for proxied traffic.
const DEFAULT_PROXY_CAPTURE_TIMEOUT: Duration = Duration::from_secs(30);

/// Starts a live [`CaptureProxy`] forwarding to `upstream` on `listen_addr`, waits until at
/// least `max_requests` exchanges are captured (bounded by timeout), shuts down cleanly,
/// and synthesizes a complete `.cli-anything` workspace.
pub fn capture_proxy_session(
    upstream: &str,
    listen_addr: &str,
    max_requests: usize,
    cli_name: &str,
    out_dir: &Path,
) -> Result<SynthesizeResult, ToolError> {
    validate_cli_name(cli_name)?;
    if max_requests == 0 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "max_requests must be at least 1",
        ));
    }

    let handle = CaptureProxy::new(upstream).start_on(listen_addr)?;
    let deadline = Instant::now() + DEFAULT_PROXY_CAPTURE_TIMEOUT;
    while handle.captured_exchanges().len() < max_requests {
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let mut exchanges = handle.shutdown();
    if exchanges.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Network,
            format!(
                "capture proxy on '{listen_addr}' timed out before capturing any exchanges for upstream '{upstream}'"
            ),
        ));
    }
    if exchanges.len() > max_requests {
        exchanges.truncate(max_requests);
    }

    let synthetic_har = exchanges_to_har_json(&exchanges)?;
    let mut bundle =
        synthesize_from_har(cli_name, "live-proxy", &synthetic_har, PolicyMode::CleanRoom)?;
    bundle.scrubbed_exchanges = exchanges;

    persist_workspace_bundle(
        bundle,
        cli_name,
        out_dir,
        PolicyMode::CleanRoom,
        "live-proxy".to_string(),
        "capture-proxy",
    )
}

fn exchanges_to_har_json(exchanges: &[WireExchange]) -> Result<String, ToolError> {
    let mut entries = Vec::with_capacity(exchanges.len());
    for ex in exchanges {
        let req_headers: Vec<serde_json::Value> = ex
            .request
            .headers
            .iter()
            .map(|h| serde_json::json!({ "name": h.name, "value": h.value }))
            .collect();
        let resp_headers: Vec<serde_json::Value> = ex
            .response
            .headers
            .iter()
            .map(|h| serde_json::json!({ "name": h.name, "value": h.value }))
            .collect();

        let post_data = match &ex.request.body {
            WireBody::Empty => serde_json::Value::Null,
            WireBody::Json { value, raw } => {
                let text = raw
                    .clone()
                    .unwrap_or_else(|| serde_json::to_string(value).unwrap_or_default());
                serde_json::json!({ "mimeType": "application/json", "text": text })
            }
            WireBody::Text { media_type, text } => serde_json::json!({
                "mimeType": media_type.as_deref().unwrap_or("text/plain"),
                "text": text
            }),
            WireBody::FormUrlEncoded { fields, raw } => {
                let text = raw.clone().unwrap_or_else(|| {
                    fields
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("&")
                });
                serde_json::json!({
                    "mimeType": "application/x-www-form-urlencoded",
                    "text": text
                })
            }
            WireBody::Multipart { .. } | WireBody::Protobuf { .. } | WireBody::Binary { .. } => {
                serde_json::Value::Null
            }
        };

        let (resp_mime, resp_text) = match &ex.response.body {
            WireBody::Empty => ("application/octet-stream".to_string(), String::new()),
            WireBody::Json { value, raw } => (
                "application/json".to_string(),
                raw.clone()
                    .unwrap_or_else(|| serde_json::to_string(value).unwrap_or_default()),
            ),
            WireBody::Text { media_type, text } => (
                media_type
                    .clone()
                    .unwrap_or_else(|| "text/plain".to_string()),
                text.clone(),
            ),
            WireBody::FormUrlEncoded { fields, raw } => (
                "application/x-www-form-urlencoded".to_string(),
                raw.clone().unwrap_or_else(|| {
                    fields
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("&")
                }),
            ),
            WireBody::Multipart { .. } | WireBody::Protobuf { .. } | WireBody::Binary { .. } => {
                ("application/octet-stream".to_string(), String::new())
            }
        };

        let mut req_obj = serde_json::json!({
            "method": ex.request.method,
            "url": ex.request.url,
            "httpVersion": "HTTP/1.1",
            "headers": req_headers,
            "queryString": [],
            "cookies": []
        });
        if !post_data.is_null()
            && let Some(map) = req_obj.as_object_mut()
        {
            map.insert("postData".to_string(), post_data);
        }

        entries.push(serde_json::json!({
            "request": req_obj,
            "response": {
                "status": ex.response.status,
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "headers": resp_headers,
                "cookies": [],
                "content": {
                    "size": resp_text.len(),
                    "mimeType": resp_mime,
                    "text": resp_text
                }
            }
        }));
    }

    serde_json::to_string(&serde_json::json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "cli-anything-pcap", "version": env!("CARGO_PKG_VERSION") },
            "entries": entries
        }
    }))
    .map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to serialize synthetic HAR for PCAP import: {e}"),
        )
    })
}

/// Redacts secret-like patterns (e.g. AWS documentation example `AKIA[0-9A-Z]{16}` keys,
/// GitHub tokens, Stripe live keys, JWTs, or PEM private key headers) embedded inside
/// specification descriptions and evidence metadata so synthesis does not self-trip
/// `policy_denied` on official API documentation examples.
static AWS_DOC_EXAMPLE_SECRET: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
    [
        b"wJalrXUtnFEMI/".as_slice(),
        b"K7MDENG/".as_slice(),
        b"bPxRfiCY".as_slice(),
        b"EXAMPLEKEY".as_slice(),
    ]
    .concat()
});

pub(crate) fn redact_doc_example_secrets(input: &str) -> String {
    if !input.contains("AKIA")
        && !input.contains("wJalr")
        && !input.contains("ghp_")
        && !input.contains("gho_")
        && !input.contains("ghu_")
        && !input.contains("ghs_")
        && !input.contains("ghr_")
        && !input.contains("sk_live_")
        && !input.contains("eyJ")
        && !input.contains("-----BEGIN ")
    {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let aws_doc_example_secret = AWS_DOC_EXAMPLE_SECRET.as_slice();

    while i < len {
        // 1. AWS Access Key ID: `AKIA[0-9A-Z]{16}`
        if i + 20 <= len
            && &bytes[i..i + 4] == b"AKIA"
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            out.push_str("<REDACTED:AWS_ACCESS_KEY_EXAMPLE>");
            i += 20;
            continue;
        }
        // 1b. Companion AWS docs example secret access key
        let sec_len = aws_doc_example_secret.len();
        if i + sec_len <= len && &bytes[i..i + sec_len] == aws_doc_example_secret {
            out.push_str("<REDACTED:AWS_SECRET_KEY_EXAMPLE>");
            i += sec_len;
            continue;
        }
        // 2. GitHub token: `gh[pousr]_[A-Za-z0-9]{20,}`
        if i + 24 <= len
            && bytes[i] == b'g'
            && bytes[i + 1] == b'h'
            && matches!(bytes[i + 2], b'p' | b'o' | b'u' | b's' | b'r')
            && bytes[i + 3] == b'_'
        {
            let mut end = i + 4;
            while end < len && bytes[end].is_ascii_alphanumeric() {
                end += 1;
            }
            if end - (i + 4) >= 20 {
                out.push_str("<REDACTED:GITHUB_TOKEN_EXAMPLE>");
                i = end;
                continue;
            }
        }
        // 3. Stripe live key: `sk_live_[A-Za-z0-9]{16,}`
        if i + 24 <= len && &bytes[i..i + 8] == b"sk_live_" {
            let mut end = i + 8;
            while end < len && bytes[end].is_ascii_alphanumeric() {
                end += 1;
            }
            if end - (i + 8) >= 16 {
                out.push_str("<REDACTED:STRIPE_KEY_EXAMPLE>");
                i = end;
                continue;
            }
        }
        // 4. JWT: `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`
        if i + 23 <= len && &bytes[i..i + 3] == b"eyJ" {
            let is_b64url = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
            let mut p1 = i + 3;
            while p1 < len && is_b64url(bytes[p1]) {
                p1 += 1;
            }
            if p1 - (i + 3) >= 10 && p1 < len && bytes[p1] == b'.' {
                let mut p2 = p1 + 1;
                while p2 < len && is_b64url(bytes[p2]) {
                    p2 += 1;
                }
                if p2 - (p1 + 1) >= 8 && p2 < len && bytes[p2] == b'.' {
                    let mut p3 = p2 + 1;
                    while p3 < len && is_b64url(bytes[p3]) {
                        p3 += 1;
                    }
                    out.push_str("<REDACTED:JWT_EXAMPLE>");
                    i = p3;
                    continue;
                }
            }
        }
        // 5. PEM private key header: `-----BEGIN [A-Z ]*PRIVATE KEY-----`
        if i + 27 <= len && &bytes[i..i + 11] == b"-----BEGIN " {
            let mut p = i + 11;
            while p < len && (bytes[p].is_ascii_uppercase() || bytes[p] == b' ') {
                p += 1;
            }
            if let Some(rel) = input.get(i..).and_then(|s| s.find("PRIVATE KEY-----")) {
                let end = i + rel + "PRIVATE KEY-----".len();
                let middle = &bytes[i + 11..i + rel];
                if middle
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || *b == b' ')
                {
                    out.push_str("<REDACTED:PRIVATE_KEY_PEM_EXAMPLE>");
                    i = end;
                    continue;
                }
            }
        }

        // Advance one UTF-8 character safely.
        if let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn has_doc_example_secret_prefix(input: &str) -> bool {
    input.contains("AKIA")
        || input.contains("wJalr")
        || input.contains("ghp_")
        || input.contains("gho_")
        || input.contains("ghu_")
        || input.contains("ghs_")
        || input.contains("ghr_")
        || input.contains("sk_live_")
        || input.contains("eyJ")
        || input.contains("-----BEGIN ")
}

fn json_has_doc_example_secret_prefix(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::String(s) => has_doc_example_secret_prefix(s),
        serde_json::Value::Array(arr) => arr.iter().any(json_has_doc_example_secret_prefix),
        serde_json::Value::Object(map) => map.values().any(json_has_doc_example_secret_prefix),
        _ => false,
    }
}

fn redact_doc_example_secrets_in_place(s: &mut String) {
    if has_doc_example_secret_prefix(s) {
        *s = redact_doc_example_secrets(s);
    }
}

fn redact_json_strings(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => {
            redact_doc_example_secrets_in_place(s);
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                redact_json_strings(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                redact_json_strings(v);
            }
        }
        _ => {}
    }
}

fn sanitize_spec_bundle_secrets(bundle: &mut SynthesisBundle) {
    redact_doc_example_secrets_in_place(&mut bundle.target.description);
    for ep in &mut bundle.target.endpoints {
        redact_doc_example_secrets_in_place(&mut ep.description);
        for p in &mut ep.params {
            if let Some(desc) = &mut p.description {
                redact_doc_example_secrets_in_place(desc);
            }
        }
    }
    for unk in &mut bundle.target.unknowns {
        redact_doc_example_secrets_in_place(&mut unk.question);
        redact_doc_example_secrets_in_place(&mut unk.suggested_action);
    }

    let ledger_needs_redaction = bundle.ledger.iter().any(|rec| {
        has_doc_example_secret_prefix(&rec.locator)
            || has_doc_example_secret_prefix(&rec.summary)
            || rec.limitations.iter().any(|l| has_doc_example_secret_prefix(l))
            || rec.unknowns.iter().any(|u| {
                has_doc_example_secret_prefix(&u.question)
                    || has_doc_example_secret_prefix(&u.suggested_action)
            })
            || json_has_doc_example_secret_prefix(&rec.data)
    });
    if !ledger_needs_redaction {
        return;
    }

    let mut clean_ledger = EvidenceLedger::new();
    for rec in bundle.ledger.iter() {
        let mut cloned = rec.clone();
        redact_doc_example_secrets_in_place(&mut cloned.locator);
        redact_doc_example_secrets_in_place(&mut cloned.summary);
        for lim in &mut cloned.limitations {
            redact_doc_example_secrets_in_place(lim);
        }
        for unk in &mut cloned.unknowns {
            redact_doc_example_secrets_in_place(&mut unk.question);
            redact_doc_example_secrets_in_place(&mut unk.suggested_action);
        }
        redact_json_strings(&mut cloned.data);
        clean_ledger.insert(cloned);
    }
    bundle.ledger = clean_ledger;
}

fn to_pretty_json_line<T: Serialize>(
    value: &T,
    capacity: usize,
    label: &str,
) -> Result<String, ToolError> {
    let mut buf = Vec::with_capacity(capacity);
    serde_json::to_writer_pretty(&mut buf, value).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to serialize {label}: {e}"),
        )
    })?;
    buf.push(b'\n');
    String::from_utf8(buf).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("{label} serialization produced non-UTF-8: {e}"),
        )
    })
}

fn persist_workspace_bundle(
    mut bundle: SynthesisBundle,
    cli_name: &str,
    out_dir: &Path,
    policy: PolicyMode,
    source_name: String,
    resolved_format: &str,
) -> Result<SynthesizeResult, ToolError> {
    // Redact secret-like doc examples (e.g. AWS `AKIA*` keys) in spec descriptions
    // and evidence records before serialization; raw wire cassettes remain strictly gated below.
    sanitize_spec_bundle_secrets(&mut bundle);

    // Serialize all artifacts in memory first and verify zero unredacted secrets BEFORE disk I/O.
    let mut cassette_buf = Vec::with_capacity(bundle.scrubbed_exchanges.len() * 512);
    let mut total_redactions = 0usize;
    for ex in &bundle.scrubbed_exchanges {
        total_redactions += ex.redactions.len();
        serde_json::to_writer(&mut cassette_buf, ex).map_err(|e| {
            ToolError::new(
                ErrorKind::Internal,
                format!("failed to serialize scrubbed exchange: {e}"),
            )
        })?;
        cassette_buf.push(b'\n');
    }
    let cassette_jsonl = String::from_utf8(cassette_buf).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("cassette serialization produced non-UTF-8: {e}"),
        )
    })?;

    let cassette_sha256 = sha256_hex(cassette_jsonl.as_bytes());
    let mut lockfile = CassetteLockfile::new(cli_name);
    lockfile.cases.insert(
        "captured".to_string(),
        CassetteCaseMeta {
            file: "captured.cassette.jsonl".to_string(),
            sha256: cassette_sha256,
            exchanges: bundle.scrubbed_exchanges.len(),
            wildcard_pointers: Vec::new(),
            captured_with: resolved_format.to_string(),
            redactions: total_redactions,
        },
    );
    let cases_json = to_pretty_json_line(&lockfile, 512, "cases.json")?;

    let ledger_jsonl = bundle.ledger.to_jsonl()?;
    let target_ir_json = to_pretty_json_line(
        &bundle.target,
        1024 + bundle.target.endpoints.len() * 512,
        "target-ir.json",
    )?;

    let mut clispec = compile_target_to_clispec(&bundle.target);
    enrich_clispec_in_place(&bundle.target, &mut clispec);
    let conformance = validate_clispec(&clispec);
    let clispec_json = to_pretty_json_line(
        &clispec,
        4096 + clispec.commands.len() * 1024,
        "clispec.v0.3.json",
    )?;

    let ws_config = WorkspaceConfig {
        schema_version: 1,
        cli_name: cli_name.to_string(),
        version: bundle.target.version.clone(),
        policy,
        target_kind: bundle.target.kind,
        base_url: bundle.target.base_url.clone(),
        source_input: source_name,
        source_format: resolved_format.to_string(),
    };
    let ws_config_toml = toml::to_string_pretty(&ws_config).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to serialize cli-anything.toml: {e}"),
        )
    })?;

    let obligations = build_obligations_file(&bundle);
    let obligations_toml = toml::to_string_pretty(&obligations).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to serialize obligations.toml: {e}"),
        )
    })?;

    // Mandatory pre-disk secret hygiene gate across EVERY synthesized artifact.
    for (label, content) in [
        ("cassettes/captured.cassette.jsonl", cassette_jsonl.as_str()),
        ("cassettes/cases.json", cases_json.as_str()),
        ("evidence/ledger.jsonl", ledger_jsonl.as_str()),
        ("specs/target-ir.json", target_ir_json.as_str()),
        ("specs/clispec.v0.3.json", clispec_json.as_str()),
        ("cli-anything.toml", ws_config_toml.as_str()),
        ("obligations.toml", obligations_toml.as_str()),
    ] {
        let hits = scan_for_unredacted_secrets(content);
        if !hits.is_empty() {
            return Err(ToolError::new(
                ErrorKind::PolicyDenied,
                format!(
                    "refused to persist workspace: unredacted secret detected in {label}: {}",
                    hits.join("; ")
                ),
            )
            .with_hint(
                "Scrub raw credentials or add custom redaction rules before synthesizing this input",
            ));
        }
    }

    // Acquire exclusive workspace lock before persisting all files atomically.
    let _ws_lock = crate::safefile::acquire_workspace_lock(out_dir)?;
    write_atomic(&out_dir.join("cli-anything.toml"), ws_config_toml.as_bytes())?;
    write_atomic(
        &out_dir.join("evidence/ledger.jsonl"),
        ledger_jsonl.as_bytes(),
    )?;
    write_atomic(
        &out_dir.join("cassettes/captured.cassette.jsonl"),
        cassette_jsonl.as_bytes(),
    )?;
    write_atomic(&out_dir.join("cassettes/cases.json"), cases_json.as_bytes())?;
    write_atomic(
        &out_dir.join("specs/target-ir.json"),
        target_ir_json.as_bytes(),
    )?;
    write_atomic(
        &out_dir.join("specs/clispec.v0.3.json"),
        clispec_json.as_bytes(),
    )?;
    write_atomic(
        &out_dir.join("obligations.toml"),
        obligations_toml.as_bytes(),
    )?;

    // Preserve existing human rules on re-synthesis; create an empty rules.jsonl on fresh workspaces.
    let rules_path = out_dir.join("rules.jsonl");
    if !rules_path.exists() {
        write_atomic(&rules_path, b"")?;
    }

    let cassettes_written = usize::from(!bundle.scrubbed_exchanges.is_empty());

    Ok(SynthesizeResult {
        workspace_dir: out_dir.to_path_buf(),
        cli_name: cli_name.to_string(),
        endpoints: bundle.target.endpoints.len(),
        cassettes_written,
        redactions: total_redactions,
        evidence_count: bundle.ledger.len(),
        unknowns: bundle.target.unknowns.len(),
        clispec_score: conformance.score,
    })
}

fn build_obligations_file(bundle: &SynthesisBundle) -> ObligationsFile {
    let mut items = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for ep in &bundle.target.endpoints {
        let id = format!("ep_{}", ep.command_path.replace([' ', '-'], "_"));
        if seen_ids.insert(id.clone()) {
            let status = if ep.evidence_ids.is_empty() {
                "pending"
            } else {
                "satisfied"
            };
            items.push(ObligationItem {
                id,
                kind: "endpoint_coverage".to_string(),
                status: status.to_string(),
                detail: format!(
                    "{} {} -> `{}` ({} evidence record(s))",
                    ep.method,
                    ep.path_template,
                    ep.command_path,
                    ep.evidence_ids.len()
                ),
            });
        }
    }

    if (!matches!(bundle.target.auth, AuthFlow::None) || !bundle.target.auth_alternatives.is_empty())
        && seen_ids.insert("auth_flow".to_string())
    {
        let describe_auth = |flow: &AuthFlow| -> String {
            match flow {
                AuthFlow::None => "none".to_string(),
                AuthFlow::ApiKey { name, env_var, .. } => {
                    format!("API key header/query '{name}' sourced from ${env_var}")
                }
                AuthFlow::BearerToken { env_var, .. } => {
                    format!("Bearer token sourced from ${env_var}")
                }
                AuthFlow::BasicAuth { env_var } => {
                    format!("HTTP Basic Auth credentials sourced from ${env_var}")
                }
                AuthFlow::OAuth2Pkce { token_url, .. } => {
                    format!("OAuth2 PKCE flow ({token_url})")
                }
                AuthFlow::OAuth2DeviceCode { token_url, .. } => {
                    format!("OAuth2 Device Code flow ({token_url})")
                }
                AuthFlow::BrowserSession { .. } => {
                    "Browser session cookies (local keyring)".to_string()
                }
                AuthFlow::PasswordLogin { login_path, .. } => {
                    format!("Username/password login ({login_path})")
                }
                AuthFlow::MutualTls {
                    cert_env_var,
                    key_env_var,
                } => format!("mTLS (${cert_env_var}, ${key_env_var})"),
                AuthFlow::HmacSigning { algorithm, .. } => format!("HMAC signing ({algorithm})"),
            }
        };
        let mut auth_desc = describe_auth(&bundle.target.auth);
        let alt_descs: Vec<String> = bundle
            .target
            .auth_alternatives
            .iter()
            .filter(|a| !matches!(a, AuthFlow::None))
            .map(describe_auth)
            .collect();
        if !alt_descs.is_empty() {
            auth_desc.push_str(&format!("; alternatives: {}", alt_descs.join(", ")));
        }
        items.push(ObligationItem {
            id: "auth_flow".to_string(),
            kind: "auth_contract".to_string(),
            status: "satisfied".to_string(),
            detail: auth_desc,
        });
    }

    for unk in &bundle.target.unknowns {
        if seen_ids.insert(unk.id.clone()) {
            items.push(ObligationItem {
                id: unk.id.clone(),
                kind: unk.kind.clone(),
                status: if unk.resolved { "satisfied" } else { "pending" }.to_string(),
                detail: format!("{} Suggested action: {}", unk.question, unk.suggested_action),
            });
        }
    }

    for unk in bundle.ledger.unresolved_unknowns() {
        if seen_ids.insert(unk.id.clone()) {
            items.push(ObligationItem {
                id: unk.id.clone(),
                kind: unk.kind.clone(),
                status: "pending".to_string(),
                detail: format!("{} Suggested action: {}", unk.question, unk.suggested_action),
            });
        }
    }

    ObligationsFile {
        schema_version: 1,
        items,
    }
}

/// Loads `specs/target-ir.json` from a synthesized workspace and invokes deterministic codegen.
pub fn generate_for_workspace(ws_dir: &Path) -> Result<GeneratedArtifacts, ToolError> {
    let _ws_lock = crate::safefile::acquire_workspace_lock(ws_dir)?;
    let ir_path = ws_dir.join("specs/target-ir.json");
    let raw_bytes = crate::safefile::read_regular_bounded(&ir_path, 32 * 1024 * 1024).map_err(|e| {
        let kind = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::PolicyDenied
        };
        ToolError::new(
            kind,
            format!("cannot safely read workspace TargetSpec '{}': {e}", ir_path.display()),
        )
        .with_hint("Run 'cli-anything synthesize <input> --name <cli> --out <ws>' first")
    })?;
    let raw = String::from_utf8(raw_bytes).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("workspace TargetSpec '{}' is not valid UTF-8: {e}", ir_path.display()),
        )
    })?;

    let secret_hits = scan_for_unredacted_secrets(&raw);
    if !secret_hits.is_empty() {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            format!(
                "refused to generate from target-ir.json containing unredacted secrets: {}",
                secret_hits.join("; ")
            ),
        ));
    }

    let target: TargetSpec = serde_json::from_str(&raw).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid TargetSpec JSON in '{}': {e}", ir_path.display()),
        )
    })?;

    generate_workspace_artifacts(&target, ws_dir)
}

/// Reads `<ws>/obligations.toml` and computes pending vs satisfied obligation counts.
pub fn workspace_obligations(ws_dir: &Path) -> Result<ObligationsReport, ToolError> {
    let path = ws_dir.join("obligations.toml");
    let raw_bytes = crate::safefile::read_regular_bounded(&path, 8 * 1024 * 1024).map_err(|e| {
        let kind = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::PolicyDenied
        };
        ToolError::new(
            kind,
            format!("cannot safely read workspace obligations '{}': {e}", path.display()),
        )
        .with_hint("Synthesize a workspace first so obligations.toml is initialized")
    })?;
    let raw = String::from_utf8(raw_bytes).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("workspace obligations '{}' is not valid UTF-8: {e}", path.display()),
        )
    })?;

    let file: ObligationsFile = toml::from_str(&raw).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid TOML in '{}': {e}", path.display()),
        )
    })?;

    let pending_count = file
        .items
        .iter()
        .filter(|item| !is_obligation_satisfied(&item.status))
        .count();

    Ok(ObligationsReport {
        all_satisfied: pending_count == 0,
        pending_count,
        items: file.items,
    })
}

fn is_obligation_satisfied(status: &str) -> bool {
    status.eq_ignore_ascii_case("satisfied") || status.eq_ignore_ascii_case("waived")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn aws_doc_example_access_key_redacted_during_workspace_synthesis() {
        let tmp = std::env::temp_dir().join(format!(
            "cli_anything_aws_doc_redact_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("create tmp dir");

        let spec_path = tmp.join("aws_sts.json");
        let ws_dir = tmp.join("ws");
        let example_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let example_secret = ["wJalrXUtnFEMI/", "K7MDENG/", "bPxRfiCY", "EXAMPLEKEY"].concat();
        let aws_spec = format!(
            r#"{{
            "openapi": "3.0.0",
            "info": {{
                "title": "AWS Security Token Service",
                "description": "Example key ID: {example_key} secret: {example_secret}"
            }},
            "servers": [{{ "url": "https://sts.amazonaws.com" }}],
            "components": {{
                "securitySchemes": {{
                    "hmac": {{
                        "type": "apiKey",
                        "name": "Authorization",
                        "in": "header",
                        "x-amazon-apigateway-authtype": "awsSigv4"
                    }}
                }}
            }},
            "paths": {{
                "/": {{
                    "post": {{
                        "summary": "AssumeRole using example {example_key} / {example_secret}",
                        "parameters": [
                            {{
                                "name": "RoleArn",
                                "in": "query",
                                "description": "Docs example credential {example_key} / {example_secret}",
                                "schema": {{ "type": "string" }}
                            }}
                        ]
                    }}
                }}
            }}
        }}"#
        );
        fs::write(&spec_path, aws_spec).expect("write aws spec");

        let res = synthesize_workspace(&spec_path, "aws-sts", &ws_dir, PolicyMode::CleanRoom)
            .expect("AWS spec with doc-example AKIA key must synthesize without policy_denied");
        assert_eq!(res.endpoints, 1);

        let ledger_text =
            fs::read_to_string(ws_dir.join("evidence/ledger.jsonl")).expect("read ledger");
        assert!(!ledger_text.contains(&example_key));
        assert!(!ledger_text.contains(&example_secret));
        assert!(ledger_text.contains("<REDACTED:AWS_ACCESS_KEY_EXAMPLE>"));
        assert!(ledger_text.contains("<REDACTED:AWS_SECRET_KEY_EXAMPLE>"));

        let ir_text =
            fs::read_to_string(ws_dir.join("specs/target-ir.json")).expect("read target-ir");
        assert!(!ir_text.contains(&example_key));
        assert!(!ir_text.contains(&example_secret));
        assert!(ir_text.contains("<REDACTED:AWS_SECRET_KEY_EXAMPLE>"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn synthesize_and_generate_produce_byte_identical_clispec() {
        let tmp = std::env::temp_dir().join(format!(
            "cli_anything_clispec_drift_regression_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("create tmp dir");

        let spec_path = tmp.join("petstore.json");
        let ws_dir = tmp.join("ws");
        let openapi_spec = r#"{
            "openapi": "3.0.3",
            "info": {
                "title": "Petstore Drift Check API",
                "version": "1.2.3"
            },
            "servers": [{ "url": "https://api.petstore.example" }],
            "components": {
                "securitySchemes": {
                    "bearerAuth": {
                        "type": "http",
                        "scheme": "bearer"
                    }
                }
            },
            "paths": {
                "/v1/pets": {
                    "get": {
                        "operationId": "listPets",
                        "summary": "List pets",
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        }"#;
        fs::write(&spec_path, openapi_spec).expect("write openapi spec");

        let synth = synthesize_workspace(&spec_path, "petstore-drift", &ws_dir, PolicyMode::CleanRoom)
            .expect("synthesize_workspace failed");
        assert_eq!(synth.clispec_score, 100);

        let clispec_path = ws_dir.join("specs/clispec.v0.3.json");
        let bytes_after_synth = fs::read(&clispec_path).expect("read clispec after synthesize");
        let sha_after_synth = sha256_hex(&bytes_after_synth);

        let _gen = generate_for_workspace(&ws_dir).expect("generate_for_workspace failed");
        let bytes_after_gen = fs::read(&clispec_path).expect("read clispec after generate");
        let sha_after_gen = sha256_hex(&bytes_after_gen);

        assert_eq!(
            sha_after_synth, sha_after_gen,
            "specs/clispec.v0.3.json drifted between synthesize and generate"
        );
        assert_eq!(bytes_after_synth, bytes_after_gen);

        // Verify enriched entries (--max-bytes, mcp-serve, auth login) are already present after synthesize.
        let text = String::from_utf8_lossy(&bytes_after_synth);
        assert!(text.contains("--max-bytes"));
        assert!(text.contains("mcp-serve"));
        assert!(text.contains("auth login"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
