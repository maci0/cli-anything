//! Desktop app lift providers: Electron ASAR (`AuthorizedDeep`), Linux D-Bus Introspection XML
//! (`CleanRoom`), and macOS `.sdef` AppleScript scripting dictionaries (`CleanRoom`).

use crate::graphql::to_kebab_case;
use crate::{SynthesisBundle, enforce_policy, extract_js_routes};
use cli_anything_evidence::{
    Confidence, ErrorKind, EvidenceLedger, EvidenceRecord, ResidualUnknown, SourceKind, ToolError,
};
use cli_anything_ir::clispec::{Cardinality, Effects, FieldItems, FieldType, OutputField, OutputKind};
use cli_anything_ir::{
    AuthFlow, EndpointSpec, ParamLocation, ParamSpec, PolicyMode, TargetKind, TargetSpec,
};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

/// Report from static inspection of an Electron `.asar` archive (`AuthorizedDeep`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsarReport {
    pub files: Vec<String>,
    pub ipc_channels: Vec<String>,
    pub api_routes: Vec<String>,
}

/// Summary of static inspection of a macOS `.app.zip`, unpacked `.app` directory,
/// `.tar.gz`/`.tgz` release archive, or generic `.zip` archive (`AuthorizedDeep`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosAppReport {
    pub app_name: Option<String>,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub executable: Option<String>,
    pub url_schemes: Vec<String>,
    pub sdef_files: Vec<String>,
    pub sdef_commands: Vec<String>,
    pub has_electron_asar: bool,
    pub ipc_channels: Vec<String>,
    #[serde(default)]
    pub tauri_commands: Vec<String>,
    pub api_routes: Vec<String>,
    pub entries_count: usize,
    #[serde(default)]
    pub auth_detected: AuthFlow,
}

/// Report from inspecting a persisted desktop project/data file (SQLite 3, JSON, TOML, XML/Plist).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedFormatReport {
    pub format: String,
    pub root_keys: Vec<String>,
    pub suggested_commands: Vec<String>,
}

/// Report from static inspection of a native binary (ELF, PE, Mach-O), JVM `.jar`/`.war`, or
/// Linux package/bundle (`.deb`, `.rpm`, `.AppImage`) (`AuthorizedDeep`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeBinaryReport {
    pub format: String,
    pub origins: Vec<String>,
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub auth_detected: AuthFlow,
    #[serde(default)]
    pub tauri_commands: Vec<String>,
    #[serde(default)]
    pub ipc_channels: Vec<String>,
}

/// Maximum size of a single ASAR file entry scanned for IPC/API strings (8 MiB).
const MAX_ASAR_SCANNED_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum decompressed size for regular plist/sdef/text entries inside an archive (16 MiB).
const MAX_MACOS_ZIP_TEXT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum decompressed size for an embedded `app.asar` inside an archive (256 MiB).
const MAX_MACOS_ZIP_ASAR_BYTES: usize = 256 * 1024 * 1024;
/// Maximum decompressed size for an embedded native executable inside a `.zip`/`.tar.gz` (512 MiB).
const MAX_MACOS_ZIP_BINARY_BYTES: usize = 512 * 1024 * 1024;
/// Maximum byte slice scanned in a native ELF/PE/Mach-O binary (512 MiB).
const MAX_NATIVE_BINARY_SCAN_BYTES: usize = 512 * 1024 * 1024;
/// Maximum number of endpoints returned from a single native binary inspection.
const MAX_NATIVE_BINARY_ENDPOINTS: usize = 256;
/// Maximum total decompressed bytes streamed from a `.tar.gz`/`.tgz` or CPIO archive (512 MiB).
const MAX_TAR_STREAM_BYTES: usize = 512 * 1024 * 1024;
/// Maximum number of `.class` files scanned in a single JVM `.jar`/`.war` archive.
const MAX_JVM_CLASS_FILES: usize = 4096;
/// Maximum size of a single `.class` file scanned in a JVM `.jar`/`.war` (4 MiB).
const MAX_JVM_CLASS_BYTES: usize = 4 * 1024 * 1024;
/// Maximum total decompressed bytes scanned from PyInstaller CArchive entries (32 MiB).
const MAX_PYINSTALLER_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
/// Maximum number of embedded native binaries scanned inside a generic `.zip`/`.tar.gz`/package.
const MAX_ARCHIVE_NATIVE_BINARIES: usize = 8;
/// Maximum byte slice scanned for embedded zlib/gzip streams in AppImage/DMG/Tauri binaries (64 MiB).
const MAX_EMBEDDED_CONTAINER_SCAN_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of embedded zlib/gzip streams decompressed from a single container/binary.
const MAX_EMBEDDED_STREAMS: usize = 128;
/// Maximum probe attempts when scanning raw bytes for zlib/gzip stream headers.
const MAX_EMBEDDED_SCAN_ATTEMPTS: usize = 2048;
/// Maximum decompressed size for a single embedded zlib/gzip stream (2 MiB).
const MAX_EMBEDDED_STREAM_DECOMPRESSED_BYTES: usize = 2 * 1024 * 1024;
/// Maximum total decompressed bytes across embedded zlib/gzip streams (16 MiB).
const MAX_EMBEDDED_TOTAL_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of Tauri IPC commands collected from a single binary/package.
const MAX_TAURI_COMMANDS: usize = 256;

/// Inspects an Electron `.asar` binary archive under `AuthorizedDeep` policy.
///
/// Parses the real Chromium 16-byte Pickle header + JSON file tree and scans embedded JS/TS/JSON
/// application files (skipping `node_modules/` and test fixtures) for `ipcMain.handle` /
/// `ipcRenderer.invoke` channels and API routes.
pub fn inspect_electron_asar_bytes(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<AsarReport, ToolError> {
    enforce_policy("electron-asar", policy)?;

    if bytes.len() < 16 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is too small to contain a valid ASAR Pickle header"),
        ));
    }

    let _data_size = read_u32_le(bytes, 0).ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, "invalid ASAR header: missing pickle size")
    })?;
    let header_size = read_u32_le(bytes, 4).ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, "invalid ASAR header: missing header size")
    })? as usize;
    let _header_payload_size = read_u32_le(bytes, 8).ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, "invalid ASAR header: missing payload size")
    })?;
    let json_len = read_u32_le(bytes, 12).ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, "invalid ASAR header: missing JSON length")
    })? as usize;

    let json_end = 16usize.checked_add(json_len).ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, "invalid ASAR header: JSON length overflow")
    })?;
    let base_offset = 8usize.checked_add(header_size).ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, "invalid ASAR header: header size overflow")
    })?;

    if json_end > bytes.len() || base_offset > bytes.len() || json_end > base_offset {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' has truncated or malformed ASAR Pickle header"),
        ));
    }

    let header_json: serde_json::Value = serde_json::from_slice(&bytes[16..json_end]).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' contains invalid ASAR JSON tree: {e}"),
        )
    })?;

    let mut files = Vec::new();
    let mut ipc_channels = BTreeSet::new();
    let mut api_routes = BTreeSet::new();

    walk_asar_tree(
        &header_json,
        "",
        bytes,
        base_offset,
        &mut files,
        &mut ipc_channels,
        &mut api_routes,
    );

    files.sort();

    Ok(AsarReport {
        files,
        ipc_channels: ipc_channels.into_iter().collect(),
        api_routes: api_routes.into_iter().collect(),
    })
}

fn is_asar_noise_path(path: &str) -> bool {
    path.split('/').any(|seg| {
        matches!(
            seg,
            "node_modules" | "test" | "tests" | "__tests__" | "__mocks__" | "fixtures"
        )
    })
}

fn walk_asar_tree(
    node: &serde_json::Value,
    prefix: &str,
    archive: &[u8],
    base_offset: usize,
    files: &mut Vec<String>,
    ipc_channels: &mut BTreeSet<String>,
    api_routes: &mut BTreeSet<String>,
) {
    let Some(obj) = node.as_object() else {
        return;
    };

    if let Some(children) = obj.get("files").and_then(serde_json::Value::as_object) {
        for (name, child) in children {
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            walk_asar_tree(
                child,
                &path,
                archive,
                base_offset,
                files,
                ipc_channels,
                api_routes,
            );
        }
        return;
    }

    // Leaf file entry
    if !prefix.is_empty() {
        files.push(prefix.to_string());
    }

    if is_asar_noise_path(prefix) {
        return;
    }

    let is_unpacked = obj
        .get("unpacked")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if is_unpacked {
        return;
    }

    let size = obj.get("size").and_then(serde_json::Value::as_u64);
    let offset = obj
        .get("offset")
        .and_then(|v| {
            v.as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| v.as_u64())
        });

    if let (Some(sz), Some(off)) = (size, offset) {
        if (sz as usize) > MAX_ASAR_SCANNED_FILE_BYTES {
            return;
        }
        let lower = prefix.to_ascii_lowercase();
        let should_scan = lower.ends_with(".js")
            || lower.ends_with(".mjs")
            || lower.ends_with(".cjs")
            || lower.ends_with(".ts")
            || lower.ends_with(".json");

        if should_scan {
            let start = base_offset.saturating_add(off as usize);
            let end = start.saturating_add(sz as usize);
            if let Some(slice) = archive.get(start..end) {
                let text = String::from_utf8_lossy(slice);
                scan_electron_js(&text, ipc_channels, api_routes);
            }
        }
    }
}

fn ipc_channel_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:ipcMain\.(?:handle|handleOnce|on|once)|ipcRenderer\.(?:invoke|send|sendSync))\s*\(\s*["'`]([^"'`]+)["'`]"#,
        )
        .ok()
    })
    .as_ref()
}

fn http_url_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"https?://[A-Za-z0-9._-]+(?::[0-9]+)?(?:/[A-Za-z0-9_./{}$:-]*)?"#).ok()
    })
    .as_ref()
}

fn is_valid_ipc_channel(ch: &str) -> bool {
    !ch.is_empty()
        && ch.len() <= 128
        && !ch.contains("${")
        && !ch.contains('\n')
        && !ch.contains('\r')
        && ch.chars().all(|c| !c.is_control())
}

fn is_valid_http_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || !host.contains('.')
        || host.starts_with('.')
        || host.ends_with('.')
    {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let valid_labels = labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    });
    if !valid_labels {
        return false;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let tld = labels[labels.len() - 1].to_ascii_lowercase();
    let valid_tld_syntax = (tld.len() >= 2
        && tld.len() <= 24
        && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || (tld.starts_with("xn--") && tld.len() >= 6);
    valid_tld_syntax && !is_malformed_pseudo_tld(&tld)
}

fn is_malformed_pseudo_tld(tld: &str) -> bool {
    if matches!(
        tld,
        "css"
            | "hortcut"
            | "icon"
            | "language"
            | "style"
            | "years"
            | "deverror"
            | "tld"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "svg"
            | "ico"
            | "html"
            | "htm"
            | "xml"
            | "json"
            | "txt"
            | "js"
            | "ts"
            | "kt"
            | "java"
            | "class"
            | "dex"
            | "apk"
            | "zip"
            | "pdf"
            | "tar"
            | "gz"
            | "bz2"
            | "tgz"
            | "dmg"
            | "proto"
            | "go"
            | "rs"
            | "placeholder"
            | "local"
            | "internal"
            | "invalid"
    ) {
        return true;
    }
    if tld.starts_with("sock") || tld.starts_with("exe") || (tld.len() > 3 && tld.starts_with("dev"))
    {
        return true;
    }
    let real_longer_tlds = [
        "community",
        "company",
        "computer",
        "network",
        "organic",
        "compare",
        "commerce",
    ];
    if !real_longer_tlds.contains(&tld) {
        for short_tld in ["com", "org", "net", "gov", "edu"] {
            if tld.len() > short_tld.len() && tld.starts_with(short_tld) {
                return true;
            }
        }
    }
    false
}

fn is_archive_path(lower_path: &str) -> bool {
    lower_path.ends_with(".tar.gz")
        || lower_path.ends_with(".tar.bz2")
        || lower_path.ends_with(".tar.xz")
        || lower_path.ends_with(".tgz")
        || lower_path.ends_with(".zip")
        || lower_path.ends_with(".dmg")
}

fn scan_electron_js(
    source: &str,
    ipc_channels: &mut BTreeSet<String>,
    api_routes: &mut BTreeSet<String>,
) {
    if let Some(re) = ipc_channel_regex() {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let ch = m.as_str().trim();
                if is_valid_ipc_channel(ch) {
                    ipc_channels.insert(ch.to_string());
                }
            }
        }
    }
    for route in extract_js_routes(source) {
        api_routes.insert(route);
    }
    if let Some(re) = http_url_regex() {
        for m in re.find_iter(source) {
            let candidate = m.as_str();
            if let Ok(u) = url::Url::parse(candidate)
                && let Some(host) = u.host_str()
                && is_valid_http_host(host)
                && !is_ignored_electron_inspect_host(host)
                && !is_archive_path(&u.path().to_ascii_lowercase())
            {
                api_routes.insert(candidate.to_string());
            }
        }
    }
}

fn is_ignored_electron_inspect_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if h.ends_with(".example.com") && h != "www.example.com" && h != "home.example.com" {
        return false;
    }
    is_ignored_desktop_host(&h)
}

/// Synthesizes a deterministic [`TargetSpec`] (`TargetKind::Desktop`) and [`EvidenceLedger`]
/// from an Electron `.asar` binary archive under `AuthorizedDeep` policy.
///
/// Guarantees unique, collision-free `clispec` v0.3 command paths for all discovered IPC channels
/// (and clean API routes when present), with zero reserved-command or global-flag collisions.
pub fn synthesize_from_asar_bytes(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let report = inspect_electron_asar_bytes(source_name, bytes, policy)?;
    synthesize_from_asar_report(cli_name, source_name, &report, policy)
}

fn synthesize_from_asar_report(
    cli_name: &str,
    source_name: &str,
    report: &AsarReport,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();
    let mut seen_commands = reserved_cli_commands();

    for channel in &report.ipc_channels {
        push_electron_ipc_endpoint(
            &mut ledger,
            &mut endpoints,
            &mut seen_commands,
            source_name,
            channel,
        );
    }

    let extra_origins = extract_clean_desktop_origins(&report.api_routes);
    if endpoints.is_empty() {
        for route in &report.api_routes {
            if let Some(norm_path) = normalize_desktop_api_route(route) {
                push_desktop_http_endpoint(
                    &mut ledger,
                    &mut endpoints,
                    &mut seen_commands,
                    source_name,
                    &norm_path,
                );
            }
        }
    }

    if endpoints.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("no Electron IPC channels or API routes discovered in ASAR '{source_name}'"),
        )
        .with_hint(
            "Verify the ASAR archive contains Electron JS/TS sources with ipcMain/ipcRenderer calls or API routes",
        ));
    }

    endpoints.sort_by(|a, b| a.command_path.cmp(&b.command_path));

    let unknowns = vec![ResidualUnknown {
        id: "unk_asar_runtime".to_string(),
        kind: "desktop_ipc_schema".to_string(),
        question: "Static ASAR inspection discovered IPC channels without runtime payload schemas."
            .to_string(),
        suggested_action:
            "Verify IPC request/response payload contracts against an authorized Electron session."
                .to_string(),
        resolved: false,
    }];

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!("Electron Desktop CLI synthesized from '{source_name}' (.asar)"),
            kind: TargetKind::Desktop,
            policy,
            base_url: format!("electron-ipc://{cli_name}"),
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

fn push_electron_ipc_endpoint(
    ledger: &mut EvidenceLedger,
    endpoints: &mut Vec<EndpointSpec>,
    seen_commands: &mut BTreeSet<String>,
    source_name: &str,
    channel: &str,
) {
    let (raw_group, raw_action) = if let Some((g, action)) = channel.rsplit_once(':') {
        (g, action)
    } else if let Some((g, action)) = channel.rsplit_once('/') {
        (g, action)
    } else {
        ("ipc", channel)
    };

    let mut group = kebab_desktop_token(raw_group);
    if is_reserved_top_level(&group) {
        group = format!("ipc-{group}");
    }
    let action = kebab_desktop_token(raw_action);
    let command_path = unique_desktop_command_path(&group, &action, seen_commands);
    let (effects, destructive) = classify_desktop_method_effects(raw_action);
    let path_template = format!("/ipc/{}", encode_ipc_path_segment(channel));

    let rec = EvidenceRecord::new(
        SourceKind::DesktopIpc,
        format!("{source_name}#ipc/{channel}"),
        format!("Electron IPC channel '{channel}' -> {command_path}"),
        Confidence::Medium,
        serde_json::json!({
            "transport": "electron-ipc",
            "channel": channel,
            "command_path": command_path,
        }),
    );
    let ev_id = ledger.insert(rec);

    endpoints.push(EndpointSpec {
        command_path,
        description: format!("Invoke Electron IPC channel '{channel}'"),
        method: "IPC_INVOKE".to_string(),
        path_template,
        effects,
        output_kind: OutputKind::Data,
        cardinality: Some(Cardinality::Single),
        pagination: None,
        destructive,
        idempotency_header: None,
        static_headers: Vec::new(),
        params: vec![ParamSpec {
            default: None,
            name: "payload".to_string(),
            cli_flag: "--payload".to_string(),
            location: ParamLocation::Body,
            param_type: "string".to_string(),
            required: false,
            description: Some(format!("Optional JSON payload for IPC channel '{channel}'")),
        }],
        output_fields: vec![OutputField {
            name: "result".to_string(),
            field_type: FieldType::String,
            nullable: true,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        }],
        media_type: None,
        evidence_ids: vec![ev_id],
    });
}

fn push_tauri_ipc_endpoint(
    ledger: &mut EvidenceLedger,
    endpoints: &mut Vec<EndpointSpec>,
    seen_commands: &mut BTreeSet<String>,
    source_name: &str,
    command: &str,
) {
    let (raw_group, raw_action) = if let Some(rest) = command.strip_prefix("plugin:") {
        if let Some((plugin, action)) = rest.split_once('|') {
            (format!("tauri-{plugin}"), action.to_string())
        } else {
            ("tauri-plugin".to_string(), rest.to_string())
        }
    } else if let Some((g, action)) = command.rsplit_once(':') {
        (format!("tauri-{g}"), action.to_string())
    } else {
        ("tauri".to_string(), command.to_string())
    };

    let mut group = kebab_desktop_token(&raw_group);
    if is_reserved_top_level(&group) {
        group = format!("tauri-{group}");
    }
    let action = kebab_desktop_token(&raw_action);
    let command_path = unique_desktop_command_path(&group, &action, seen_commands);
    let (effects, destructive) = classify_desktop_method_effects(&raw_action);
    let path_template = format!("/tauri/{}", encode_ipc_path_segment(command));

    let rec = EvidenceRecord::new(
        SourceKind::DesktopIpc,
        format!("{source_name}#tauri/{command}"),
        format!("Tauri IPC command '{command}' -> {command_path}"),
        Confidence::Medium,
        serde_json::json!({
            "transport": "tauri-ipc",
            "command": command,
            "command_path": command_path,
        }),
    );
    let ev_id = ledger.insert(rec);

    endpoints.push(EndpointSpec {
        command_path,
        description: format!("Invoke Tauri IPC command '{command}'"),
        method: "TAURI_INVOKE".to_string(),
        path_template,
        effects,
        output_kind: OutputKind::Data,
        cardinality: Some(Cardinality::Single),
        pagination: None,
        destructive,
        idempotency_header: None,
        static_headers: Vec::new(),
        params: vec![ParamSpec {
            default: None,
            name: "payload".to_string(),
            cli_flag: "--payload".to_string(),
            location: ParamLocation::Body,
            param_type: "string".to_string(),
            required: false,
            description: Some(format!(
                "Optional JSON arguments for Tauri IPC command '{command}'"
            )),
        }],
        output_fields: vec![OutputField {
            name: "result".to_string(),
            field_type: FieldType::String,
            nullable: true,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        }],
        media_type: None,
        evidence_ids: vec![ev_id],
    });
}

fn push_desktop_http_endpoint(
    ledger: &mut EvidenceLedger,
    endpoints: &mut Vec<EndpointSpec>,
    seen_commands: &mut BTreeSet<String>,
    source_name: &str,
    path_template: &str,
) {
    let segs: Vec<&str> = path_template
        .split('/')
        .filter(|s| !s.is_empty() && !s.starts_with('{'))
        .collect();
    let raw_group = segs.first().copied().unwrap_or("api");
    let raw_action = if segs.len() >= 2 {
        segs[1..].join("-")
    } else {
        "get".to_string()
    };
    let mut group = sanitize_desktop_token(raw_group);
    if is_reserved_top_level(&group) {
        group = format!("api-{group}");
    }
    let action = sanitize_desktop_token(&raw_action);
    let command_path = unique_desktop_command_path(&group, &action, seen_commands);

    let rec = EvidenceRecord::new(
        SourceKind::DesktopIpc,
        format!("{source_name}#http:{path_template}"),
        format!("Desktop HTTP route '{path_template}' -> {command_path}"),
        Confidence::Medium,
        serde_json::json!({
            "transport": "http",
            "path_template": path_template,
            "command_path": command_path,
        }),
    );
    let ev_id = ledger.insert(rec);

    endpoints.push(EndpointSpec {
        command_path,
        description: format!("Fetch desktop API route '{path_template}'"),
        method: "GET".to_string(),
        path_template: path_template.to_string(),
        effects: Effects::ReadOnly,
        output_kind: OutputKind::Data,
        cardinality: Some(Cardinality::Single),
        pagination: None,
        destructive: false,
        idempotency_header: None,
        static_headers: Vec::new(),
        params: Vec::new(),
        output_fields: vec![OutputField {
            name: "result".to_string(),
            field_type: FieldType::String,
            nullable: true,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        }],
        media_type: None,
        evidence_ids: vec![ev_id],
    });
}

/// Extracted components of a macOS `.app` bundle (from `.app.zip`, `.tar.gz`, or unpacked directory).
struct MacosBundleParts<'a> {
    info_plist: Option<(String, Cow<'a, [u8]>)>,
    sdef_entries: Vec<(String, Cow<'a, [u8]>)>,
    asar_entry: Option<(String, Cow<'a, [u8]>)>,
    macho_entries: Vec<(usize, String, Cow<'a, [u8]>)>,
    entries_count: usize,
}

/// Inspects a macOS `.app.zip` or generic `.zip` release archive under `AuthorizedDeep` policy.
///
/// When the archive contains a macOS `.app` bundle (`*.app/Contents/Info.plist`, `.sdef`, or
/// `app.asar`), inspects bundle metadata, `.sdef` dictionaries, Electron `app.asar`, and top-level
/// Mach-O executables. Otherwise falls back to scanning JVM `.jar`/`.war` bytecode or embedded
/// ELF/PE/Mach-O/`app.asar`/`.jar` payloads inside the archive.
pub fn inspect_macos_app_zip_bytes(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<MacosAppReport, ToolError> {
    enforce_macos_app_zip_policy(policy)?;

    let dir = parse_zip_directory(source_name, bytes)?;
    if let Some(parts) = collect_macos_bundle_parts_from_zip(bytes, &dir) {
        return Ok(inspect_macos_bundle_parts(source_name, &parts, policy));
    }

    // Fallback 1: direct JVM `.jar` / `.war` archive (fall through to generic zip if empty,
    // e.g. hybrid desktop zip bundles containing both `.class` files and native executables/plugins).
    if is_jvm_zip_directory(&dir) {
        let jvm = inspect_jvm_zip_directory(source_name, bytes, &dir, policy);
        if !jvm.endpoints.is_empty() || !jvm.tauri_commands.is_empty() {
            return Ok(native_report_to_macos_app_report(
                source_name,
                &jvm,
                dir.len(),
            ));
        }
    }

    // Fallback 2: generic `.zip` containing embedded `app.asar`, `.jar`/`.war`, or ELF/PE/Mach-O binaries.
    inspect_generic_zip_directory(source_name, bytes, &dir, policy)
}

/// Synthesizes a deterministic [`TargetSpec`] (`TargetKind::Desktop`) and [`EvidenceLedger`]
/// from a macOS `.app.zip` or generic `.zip` release archive under `AuthorizedDeep` policy.
pub fn synthesize_from_macos_app_zip_bytes(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    enforce_macos_app_zip_policy(policy)?;

    let dir = parse_zip_directory(source_name, bytes)?;
    if let Some(parts) = collect_macos_bundle_parts_from_zip(bytes, &dir) {
        return Ok(synthesize_from_macos_bundle_parts(cli_name, source_name, &parts, policy));
    }

    // Fallback 1: direct JVM `.jar` / `.war` archive (fall through to generic zip if empty).
    if is_jvm_zip_directory(&dir) {
        let jvm = inspect_jvm_zip_directory(source_name, bytes, &dir, policy);
        if !jvm.endpoints.is_empty() || !jvm.tauri_commands.is_empty() {
            return synthesize_from_native_report(cli_name, source_name, &jvm, policy);
        }
    }

    // Fallback 2: generic `.zip` containing embedded `app.asar`, `.jar`/`.war`, or ELF/PE/Mach-O binaries.
    synthesize_from_generic_zip_directory(cli_name, source_name, bytes, &dir, policy)
}

/// Inspects an unpacked macOS `.app` directory on disk (containing `Contents/Info.plist` or
/// `Contents/MacOS/`) under `AuthorizedDeep` policy.
pub fn inspect_macos_app_dir(path: &Path, policy: PolicyMode) -> Result<MacosAppReport, ToolError> {
    enforce_macos_app_zip_policy(policy)?;
    let source_name = path.to_string_lossy().into_owned();
    let parts = collect_macos_bundle_parts_from_dir(path)?;
    Ok(inspect_macos_bundle_parts(&source_name, &parts, policy))
}

/// Synthesizes a deterministic [`TargetSpec`] (`TargetKind::Desktop`) and [`EvidenceLedger`]
/// from an unpacked macOS `.app` directory on disk under `AuthorizedDeep` policy.
pub fn synthesize_from_macos_app_dir(
    cli_name: &str,
    path: &Path,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    enforce_macos_app_zip_policy(policy)?;
    let source_name = path.to_string_lossy().into_owned();
    let parts = collect_macos_bundle_parts_from_dir(path)?;
    Ok(synthesize_from_macos_bundle_parts(cli_name, &source_name, &parts, policy))
}

/// Inspects a `.tar.gz` / `.tgz` release archive under `AuthorizedDeep` policy using a pure-Rust
/// bounded streaming POSIX ustar/PAX tar reader.
///
/// Supports embedded macOS `.app/` bundles, Electron `app.asar` archives, JVM `.jar`/`.war`
/// archives, and native ELF/PE/Mach-O executables.
pub fn inspect_tar_gz_bytes(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<MacosAppReport, ToolError> {
    enforce_macos_app_zip_policy(policy)?;
    let scanned = scan_tar_gz_archive(source_name, bytes, policy)?;
    match scanned {
        TarScanResult::MacosBundle(parts) => Ok(inspect_macos_bundle_parts(source_name, &parts, policy)),
        TarScanResult::Generic {
            report,
            asar_report,
            native_report,
        } => {
            let _ = (asar_report, native_report);
            Ok(*report)
        }
    }
}

/// Synthesizes a deterministic [`TargetSpec`] (`TargetKind::Desktop`) and [`EvidenceLedger`]
/// from a `.tar.gz` / `.tgz` release archive under `AuthorizedDeep` policy.
pub fn synthesize_from_tar_gz_bytes(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    enforce_macos_app_zip_policy(policy)?;
    let scanned = scan_tar_gz_archive(source_name, bytes, policy)?;
    match scanned {
        TarScanResult::MacosBundle(parts) => {
            Ok(synthesize_from_macos_bundle_parts(cli_name, source_name, &parts, policy))
        }
        TarScanResult::Generic {
            report: _,
            asar_report,
            native_report,
        } => {
            if let Some(ref asar) = asar_report
                && !asar.ipc_channels.is_empty()
            {
                return synthesize_from_asar_report(cli_name, source_name, asar, policy);
            }
            if let Some(ref native) = native_report
                && !native.endpoints.is_empty()
            {
                return synthesize_from_native_report(cli_name, source_name, native, policy);
            }
            if let Some(ref asar) = asar_report {
                return synthesize_from_asar_report(cli_name, source_name, asar, policy);
            }
            Err(ToolError::new(
                ErrorKind::Usage,
                format!(
                    "no macOS .app bundle, Electron app.asar, JVM .jar, or native binary REST routes discovered in '{source_name}'"
                ),
            )
            .with_hint(
                "Verify the .tar.gz/.tgz archive contains a native executable, .app bundle, app.asar, or .jar with HTTP/IPC routes",
            ))
        }
    }
}

/// Inspects a JVM `.jar` or `.war` archive under `AuthorizedDeep` policy by parsing
/// `META-INF/MANIFEST.MF` and `CONSTANT_Utf8` (`tag == 1`) constant-pool entries from `.class` files.
pub fn inspect_jvm_archive_bytes(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<NativeBinaryReport, ToolError> {
    if policy == PolicyMode::CleanRoom {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            "inspecting 'jvm-archive' artifacts is refused in clean-room mode",
        )
        .with_hint(
            "Only inspect JVM archives you own or are authorized to examine; pass --policy authorized-deep",
        ));
    }
    let dir = parse_zip_directory(source_name, bytes)?;
    if !is_jvm_zip_directory(&dir) {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is not a recognized JVM .jar/.war archive (missing META-INF/MANIFEST.MF and .class entries)"),
        ));
    }
    Ok(inspect_jvm_zip_directory(source_name, bytes, &dir, policy))
}

/// Synthesizes a deterministic [`TargetSpec`] (`TargetKind::Desktop`) and [`EvidenceLedger`]
/// from a JVM `.jar` or `.war` archive under `AuthorizedDeep` policy.
pub fn synthesize_from_jvm_archive_bytes(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let report = inspect_jvm_archive_bytes(source_name, bytes, policy)?;
    synthesize_from_native_report(cli_name, source_name, &report, policy)
}

fn collect_macos_bundle_parts_from_zip<'a>(
    bytes: &'a [u8],
    dir: &[ZipEntryMeta],
) -> Option<MacosBundleParts<'a>> {
    let mut best_info_plist: Option<(usize, &ZipEntryMeta)> = None;
    let mut sdef_metas: Vec<&ZipEntryMeta> = Vec::new();
    let mut asar_meta: Option<&ZipEntryMeta> = None;
    let mut macho_metas: Vec<(usize, &ZipEntryMeta)> = Vec::new();

    for meta in dir {
        let norm = normalize_zip_entry_name(&meta.name);
        if is_ignored_macos_zip_path(&norm) {
            continue;
        }
        let lower = norm.to_ascii_lowercase();
        if lower.ends_with(".app/contents/info.plist") && !is_nested_macos_subbundle(&lower) {
            let depth = norm.matches('/').count();
            if best_info_plist.is_none_or(|(d, _)| depth < d) {
                best_info_plist = Some((depth, meta));
            }
        } else if lower.ends_with(".sdef") && lower.contains(".app/contents/resources/") {
            sdef_metas.push(meta);
        } else if lower.ends_with(".app/contents/resources/app.asar")
            && !is_nested_macos_subbundle(&lower)
            && asar_meta.is_none()
        {
            asar_meta = Some(meta);
        } else if is_top_level_macos_executable_path(&norm, &lower) {
            let depth = norm.matches('/').count();
            macho_metas.push((depth, meta));
        }
    }

    if best_info_plist.is_none() && sdef_metas.is_empty() && asar_meta.is_none() {
        return None;
    }

    let info_plist = best_info_plist.and_then(|(_, m)| {
        extract_zip_entry(bytes, m, MAX_MACOS_ZIP_TEXT_BYTES).map(|d| (m.name.clone(), d))
    });

    sdef_metas.sort_by(|a, b| a.name.cmp(&b.name));
    let mut sdef_entries = Vec::new();
    for m in sdef_metas {
        if let Some(d) = extract_zip_entry(bytes, m, MAX_MACOS_ZIP_TEXT_BYTES) {
            sdef_entries.push((m.name.clone(), d));
        }
    }

    let asar_entry = asar_meta.and_then(|m| {
        extract_zip_entry(bytes, m, MAX_MACOS_ZIP_ASAR_BYTES).map(|d| (m.name.clone(), d))
    });

    macho_metas.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
    let mut macho_entries = Vec::new();
    if sdef_entries.is_empty() && asar_entry.is_none() {
        for (depth, m) in macho_metas.into_iter().take(4) {
            if let Some(d) = extract_zip_entry(bytes, m, MAX_MACOS_ZIP_BINARY_BYTES) {
                macho_entries.push((depth, m.name.clone(), d));
            }
        }
    }

    Some(MacosBundleParts {
        info_plist,
        sdef_entries,
        asar_entry,
        macho_entries,
        entries_count: dir.len(),
    })
}

fn collect_macos_bundle_parts_from_dir(path: &Path) -> Result<MacosBundleParts<'static>, ToolError> {
    if !path.is_dir() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{}' is not a directory", path.display()),
        ));
    }

    let contents_dir = path.join("Contents");
    let plist_path = contents_dir.join("Info.plist");
    let macos_dir = contents_dir.join("MacOS");
    let resources_dir = contents_dir.join("Resources");

    if !plist_path.is_file() && !macos_dir.is_dir() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "'{}' is not a recognized unpacked macOS .app directory (missing Contents/Info.plist and Contents/MacOS/)",
                path.display()
            ),
        )
        .with_hint("Provide a macOS .app directory containing Contents/Info.plist or Contents/MacOS/"));
    }

    let bundle_dir_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("App.app");

    let mut entries_count = 0usize;

    let info_plist = if plist_path.is_file() {
        entries_count += 1;
        read_bounded_file(&plist_path, MAX_MACOS_ZIP_TEXT_BYTES)
            .map(|d| (format!("{bundle_dir_name}/Contents/Info.plist"), Cow::Owned(d)))
    } else {
        None
    };

    let mut sdef_entries = Vec::new();
    let mut asar_entry = None;
    if resources_dir.is_dir()
        && let Ok(rd) = std::fs::read_dir(&resources_dir)
    {
        let mut res_paths: Vec<std::path::PathBuf> =
            rd.filter_map(Result::ok).map(|e| e.path()).collect();
        res_paths.sort();
        for p in res_paths {
            if !p.is_file() {
                continue;
            }
            entries_count += 1;
            let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = fname.to_ascii_lowercase();
            if lower.ends_with(".sdef") {
                if let Some(d) = read_bounded_file(&p, MAX_MACOS_ZIP_TEXT_BYTES) {
                    sdef_entries.push((
                        format!("{bundle_dir_name}/Contents/Resources/{fname}"),
                        Cow::Owned(d),
                    ));
                }
            } else if lower == "app.asar"
                && asar_entry.is_none()
                && let Some(d) = read_bounded_file(&p, MAX_MACOS_ZIP_ASAR_BYTES)
            {
                asar_entry = Some((
                    format!("{bundle_dir_name}/Contents/Resources/{fname}"),
                    Cow::Owned(d),
                ));
            }
        }
    }

    let mut macho_entries = Vec::new();
    if macos_dir.is_dir()
        && let Ok(rd) = std::fs::read_dir(&macos_dir)
    {
        let mut bin_paths: Vec<std::path::PathBuf> =
            rd.filter_map(Result::ok).map(|e| e.path()).collect();
        bin_paths.sort();
        for p in bin_paths {
            if !p.is_file() {
                continue;
            }
            entries_count += 1;
            if !sdef_entries.is_empty() || asar_entry.is_some() || macho_entries.len() >= 4 {
                continue;
            }
            let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(d) = read_bounded_file(&p, MAX_MACOS_ZIP_BINARY_BYTES) {
                macho_entries.push((
                    3usize,
                    format!("{bundle_dir_name}/Contents/MacOS/{fname}"),
                    Cow::Owned(d),
                ));
            }
        }
    }

    Ok(MacosBundleParts {
        info_plist,
        sdef_entries,
        asar_entry,
        macho_entries,
        entries_count,
    })
}

fn read_bounded_file(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > max_bytes as u64 {
        return None;
    }
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    f.by_ref().take(limit).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

fn inspect_macos_bundle_parts(
    source_name: &str,
    parts: &MacosBundleParts<'_>,
    policy: PolicyMode,
) -> MacosAppReport {
    let mut app_name: Option<String> = None;
    let mut bundle_id: Option<String> = None;
    let mut version: Option<String> = None;
    let mut executable: Option<String> = None;
    let mut url_schemes = BTreeSet::new();
    let mut api_routes = BTreeSet::new();
    let mut auth_detected = AuthFlow::None;

    if let Some((info_name, payload)) = &parts.info_plist {
        let norm = normalize_zip_entry_name(info_name);
        for seg in norm.split('/') {
            if let Some(stem) = seg.strip_suffix(".app")
                && !stem.is_empty()
            {
                app_name = Some(stem.to_string());
                break;
            }
        }

        if payload.starts_with(b"bplist00") {
            let parsed_dict = extract_bplist00_dict_macos_metadata(
                payload,
                &mut app_name,
                &mut bundle_id,
                &mut version,
                &mut executable,
                &mut url_schemes,
                &mut api_routes,
            );
            if !parsed_dict
                && let Ok(strings) = crate::mobile::parse_bplist00_strings(payload)
            {
                extract_bplist_macos_metadata(
                    &strings,
                    &mut app_name,
                    &mut bundle_id,
                    &mut version,
                    &mut executable,
                    &mut url_schemes,
                    &mut api_routes,
                );
            }
        } else if let Ok(xml) = std::str::from_utf8(payload) {
            if let Some(v) = extract_xml_plist_string(xml, "CFBundleDisplayName")
                .or_else(|| extract_xml_plist_string(xml, "CFBundleName"))
            {
                app_name = Some(v);
            }
            bundle_id = extract_xml_plist_string(xml, "CFBundleIdentifier");
            version = extract_xml_plist_string(xml, "CFBundleShortVersionString")
                .or_else(|| extract_xml_plist_string(xml, "CFBundleVersion"));
            executable = extract_xml_plist_string(xml, "CFBundleExecutable");
            for scheme in extract_xml_plist_string_array(xml, "CFBundleURLSchemes") {
                url_schemes.insert(scheme);
            }
            if let Some(re) = http_url_regex() {
                for m in re.find_iter(xml) {
                    let candidate = m.as_str();
                    if let Ok(u) = url::Url::parse(candidate)
                        && let Some(host) = u.host_str()
                        && is_valid_http_host(host)
                        && !is_ignored_desktop_host(host)
                        && !u.path().to_ascii_lowercase().ends_with(".dtd")
                    {
                        api_routes.insert(candidate.to_string());
                    }
                }
            }
        }
    }

    let mut sdef_files = Vec::new();
    let mut sdef_commands = BTreeSet::new();
    for (name, payload) in &parts.sdef_entries {
        sdef_files.push(normalize_zip_entry_name(name));
        let xml = String::from_utf8_lossy(payload);
        if let Ok(bundle) = synthesize_from_sdef_xml("preview", name, &xml, policy) {
            for ep in bundle.target.endpoints {
                sdef_commands.insert(ep.command_path);
            }
        }
    }

    let mut has_electron_asar = false;
    let mut ipc_channels = BTreeSet::new();
    let mut tauri_commands = BTreeSet::new();
    if let Some((asar_name, payload)) = &parts.asar_entry {
        has_electron_asar = true;
        if let Ok(report) = inspect_electron_asar_bytes(asar_name, payload, policy) {
            for ch in report.ipc_channels {
                ipc_channels.insert(ch);
            }
            for route in report.api_routes {
                api_routes.insert(route);
            }
        }
    }

    // For native macOS apps without `.sdef` or `app.asar`, scan the top-level Mach-O executable
    // under `*.app/Contents/MacOS/*` for embedded REST/HTTP API routes, origins, and Tauri IPC.
    if sdef_files.is_empty() && !has_electron_asar && !parts.macho_entries.is_empty() {
        let selected = executable
            .as_deref()
            .and_then(|exe_name| {
                parts.macho_entries.iter().find(|(_, name, _)| {
                    normalize_zip_entry_name(name)
                        .rsplit('/')
                        .next()
                        .is_some_and(|base| base == exe_name)
                })
            })
            .or_else(|| parts.macho_entries.first());

        if let Some((_, bin_name, payload)) = selected
            && detect_native_binary_format(payload).is_some()
            && let Ok(native_report) = inspect_native_binary_bytes(bin_name, payload, policy)
        {
            if auth_detected == AuthFlow::None {
                auth_detected = native_report.auth_detected;
            }
            for origin in native_report.origins {
                api_routes.insert(origin);
            }
            for ep in native_report.endpoints {
                api_routes.insert(ep);
            }
            for cmd in native_report.tauri_commands {
                tauri_commands.insert(cmd);
            }
        }
    }

    let _ = source_name;
    MacosAppReport {
        app_name,
        bundle_id,
        version,
        executable,
        url_schemes: url_schemes.into_iter().collect(),
        sdef_files,
        sdef_commands: sdef_commands.into_iter().collect(),
        has_electron_asar,
        ipc_channels: ipc_channels.into_iter().collect(),
        tauri_commands: tauri_commands.into_iter().collect(),
        api_routes: api_routes.into_iter().collect(),
        entries_count: parts.entries_count,
        auth_detected,
    }
}

fn synthesize_from_macos_bundle_parts(
    cli_name: &str,
    source_name: &str,
    parts: &MacosBundleParts<'_>,
    policy: PolicyMode,
) -> SynthesisBundle {
    let report = inspect_macos_bundle_parts(source_name, parts, policy);

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();
    let mut seen_commands = reserved_cli_commands();

    let display_name = report
        .app_name
        .clone()
        .unwrap_or_else(|| cli_name.to_string());
    let bundle_id_str = report
        .bundle_id
        .clone()
        .unwrap_or_else(|| format!("app.{cli_name}"));
    let version = report
        .version
        .as_deref()
        .map_or_else(|| "0.1.0".to_string(), normalize_semver_version);

    // 1. Synthesize endpoints from any embedded `.sdef` AppleScript dictionaries.
    for (name, payload) in &parts.sdef_entries {
        let xml = String::from_utf8_lossy(payload);
        let sdef_source = format!("{source_name}!{}", normalize_zip_entry_name(name));
        if let Ok(sub) = synthesize_from_sdef_xml(cli_name, &sdef_source, &xml, policy) {
            for mut ep in sub.target.endpoints {
                let unique_cmd =
                    ensure_unique_command_path(&ep.command_path, "sdef", &mut seen_commands);
                ep.command_path = unique_cmd;
                let ev_id = ledger.insert(EvidenceRecord::new(
                    SourceKind::DesktopIpc,
                    format!("{sdef_source}#{}", ep.command_path),
                    format!("macOS .sdef command '{}'", ep.command_path),
                    Confidence::Verified,
                    serde_json::json!({
                        "transport": "sdef",
                        "bundle_id": bundle_id_str,
                        "command_path": ep.command_path,
                    }),
                ));
                ep.evidence_ids = vec![ev_id];
                endpoints.push(ep);
            }
        }
    }

    // 2. Synthesize endpoints from embedded Electron `app.asar` IPC channels (if any).
    for channel in &report.ipc_channels {
        push_electron_ipc_endpoint(
            &mut ledger,
            &mut endpoints,
            &mut seen_commands,
            source_name,
            channel,
        );
    }

    // 2b. Synthesize endpoints from embedded Tauri IPC commands (if any).
    for cmd in &report.tauri_commands {
        push_tauri_ipc_endpoint(
            &mut ledger,
            &mut endpoints,
            &mut seen_commands,
            source_name,
            cmd,
        );
    }

    // 3. Synthesize URL-scheme invocation command if `CFBundleURLSchemes` are declared.
    if !report.url_schemes.is_empty() {
        let cmd_path = unique_desktop_command_path("url", "open", &mut seen_commands);
        let schemes_list = report.url_schemes.join(", ");
        let ev_id = ledger.insert(EvidenceRecord::new(
            SourceKind::DesktopIpc,
            format!("{source_name}#Info.plist/CFBundleURLSchemes"),
            format!("macOS URL schemes [{schemes_list}] -> {cmd_path}"),
            Confidence::Verified,
            serde_json::json!({
                "transport": "macos-url-scheme",
                "bundle_id": bundle_id_str,
                "url_schemes": report.url_schemes,
            }),
        ));
        endpoints.push(EndpointSpec {
            command_path: cmd_path,
            description: format!("Open a custom URL scheme handled by {display_name} ({schemes_list})"),
            method: "OPEN_URL".to_string(),
            path_template: "/macos/open-url".to_string(),
            effects: Effects::NonIdempotent,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            destructive: false,
            idempotency_header: None,
            static_headers: Vec::new(),
            params: vec![ParamSpec {
                default: None,
                name: "url".to_string(),
                cli_flag: "--url".to_string(),
                location: ParamLocation::Body,
                param_type: "string".to_string(),
                required: true,
                description: Some(format!("URL using one of: {schemes_list}")),
            }],
            output_fields: vec![OutputField {
                name: "opened".to_string(),
                field_type: FieldType::Boolean,
                nullable: false,
                enum_values: Vec::new(),
                items: None,
                fields: None,
            }],
            media_type: None,
            evidence_ids: vec![ev_id],
        });
    }

    // 4. For native macOS apps without `.sdef` or `app.asar`, synthesize any real REST API routes
    // discovered from the top-level Mach-O executable.
    if report.sdef_files.is_empty() && !report.has_electron_asar {
        for route in &report.api_routes {
            if route.starts_with('/')
                && let Some(norm_path) = normalize_native_binary_route(route)
            {
                push_native_binary_http_endpoint(
                    &mut ledger,
                    &mut endpoints,
                    &mut seen_commands,
                    source_name,
                    "macho",
                    &norm_path,
                );
            }
        }
    }

    // 5. For native macOS apps without `.sdef`, `app.asar`, or embedded REST API routes (e.g.
    // AppKit/SwiftUI apps), synthesize standard bundle lifecycle & `defaults` commands backed by
    // Info.plist evidence.
    if endpoints.is_empty() {
        let lifecycle_specs: [(&str, &str, &str, &str, Effects, bool, &str); 4] = [
            (
                "app",
                "launch",
                "OPEN_APP",
                "/macos/app/launch",
                Effects::NonIdempotent,
                false,
                "Launch macOS application bundle",
            ),
            (
                "app",
                "status",
                "OSASCRIPT",
                "/macos/app/status",
                Effects::ReadOnly,
                false,
                "Check macOS application running state and bundle metadata",
            ),
            (
                "app",
                "quit",
                "OSASCRIPT",
                "/macos/app/quit",
                Effects::Idempotent,
                true,
                "Quit running macOS application bundle",
            ),
            (
                "defaults",
                "read",
                "DEFAULTS_READ",
                "/macos/defaults/read",
                Effects::ReadOnly,
                false,
                "Read macOS user defaults domain for this application",
            ),
        ];

        for (group, action, method, path_tpl, effects, destructive, desc) in lifecycle_specs {
            let cmd_path = unique_desktop_command_path(group, action, &mut seen_commands);
            let ev_id = ledger.insert(EvidenceRecord::new(
                SourceKind::DesktopIpc,
                format!("{source_name}#Info.plist/{group}/{action}"),
                format!("macOS bundle '{bundle_id_str}' -> {cmd_path}"),
                Confidence::Verified,
                serde_json::json!({
                    "transport": "macos-bundle",
                    "app_name": display_name,
                    "bundle_id": bundle_id_str,
                    "executable": report.executable,
                    "command_path": cmd_path,
                }),
            ));
            endpoints.push(EndpointSpec {
                command_path: cmd_path,
                description: format!("{desc} ({display_name} / {bundle_id_str})"),
                method: method.to_string(),
                path_template: path_tpl.to_string(),
                effects,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive,
                idempotency_header: None,
                static_headers: Vec::new(),
                params: Vec::new(),
                output_fields: vec![OutputField {
                    name: "bundle_id".to_string(),
                    field_type: FieldType::String,
                    nullable: false,
                    enum_values: Vec::new(),
                    items: None,
                    fields: None,
                }],
                media_type: None,
                evidence_ids: vec![ev_id],
            });
        }
    }

    endpoints.sort_by(|a, b| a.command_path.cmp(&b.command_path));

    let extra_origins = extract_clean_desktop_origins(&report.api_routes);
    let mut unknowns = Vec::new();
    if report.sdef_files.is_empty() && !report.has_electron_asar {
        unknowns.push(ResidualUnknown {
            id: "unk_macos_automation_surface".to_string(),
            kind: "desktop_ipc_schema".to_string(),
            question: format!(
                "macOS bundle '{display_name}' does not expose an .sdef dictionary or app.asar; static bundle/Mach-O inspection synthesized candidate commands without live runtime schemas."
            ),
            suggested_action: "Verify macOS Accessibility/AppleScript or HTTP API capabilities on an authorized macOS host.".to_string(),
            resolved: false,
        });
    }

    let auth = rebind_auth_flow_env_var(&report.auth_detected, cli_name);

    SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version,
            description: format!(
                "macOS Desktop CLI synthesized from '{display_name}' ({bundle_id_str})"
            ),
            kind: TargetKind::Desktop,
            policy,
            base_url: format!("macos-app://{bundle_id_str}"),
            extra_origins,
            auth,
            auth_alternatives: Vec::new(),
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    }
}

fn native_report_to_macos_app_report(
    source_name: &str,
    native: &NativeBinaryReport,
    entries_count: usize,
) -> MacosAppReport {
    let stem = source_name
        .rsplit('/')
        .next()
        .unwrap_or(source_name)
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .map(String::from);
    let mut api_routes = BTreeSet::new();
    for o in &native.origins {
        api_routes.insert(o.clone());
    }
    for ep in &native.endpoints {
        api_routes.insert(ep.clone());
    }
    MacosAppReport {
        app_name: stem,
        bundle_id: None,
        version: None,
        executable: Some(native.format.clone()),
        url_schemes: Vec::new(),
        sdef_files: Vec::new(),
        sdef_commands: Vec::new(),
        has_electron_asar: false,
        ipc_channels: native.ipc_channels.clone(),
        tauri_commands: native.tauri_commands.clone(),
        api_routes: api_routes.into_iter().collect(),
        entries_count,
        auth_detected: native.auth_detected.clone(),
    }
}

fn is_candidate_archive_binary_path(norm: &str) -> Option<u8> {
    if norm.is_empty() || norm.ends_with('/') || is_ignored_macos_zip_path(norm) {
        return None;
    }
    let fname = norm.rsplit('/').next().unwrap_or(norm);
    if fname.is_empty() || fname.starts_with('.') {
        return None;
    }
    let lower = fname.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "license"
            | "readme"
            | "changelog"
            | "notice"
            | "copying"
            | "authors"
            | "makefile"
            | "dockerfile"
            | "pkginfo"
    ) {
        return None;
    }
    if lower.ends_with(".exe") {
        return Some(0);
    }
    if !lower.contains('.') {
        return Some(0);
    }
    if lower.ends_with(".dll")
        || lower.ends_with(".so")
        || lower.ends_with(".dylib")
        || lower.ends_with(".bin")
        || lower.contains(".so.")
    {
        return Some(1);
    }
    None
}

fn inspect_generic_zip_directory(
    source_name: &str,
    bytes: &[u8],
    dir: &[ZipEntryMeta],
    policy: PolicyMode,
) -> Result<MacosAppReport, ToolError> {
    let (report, _, _) = scan_generic_zip_directory(source_name, bytes, dir, policy)?;
    Ok(report)
}

fn synthesize_from_generic_zip_directory(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    dir: &[ZipEntryMeta],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let (_, asar_report, native_report) =
        scan_generic_zip_directory(source_name, bytes, dir, policy)?;
    if let Some(ref asar) = asar_report
        && !asar.ipc_channels.is_empty()
    {
        return synthesize_from_asar_report(cli_name, source_name, asar, policy);
    }
    if let Some(ref native) = native_report
        && !native.endpoints.is_empty()
    {
        return synthesize_from_native_report(cli_name, source_name, native, policy);
    }
    if let Some(ref asar) = asar_report {
        return synthesize_from_asar_report(cli_name, source_name, asar, policy);
    }
    Err(ToolError::new(
        ErrorKind::Usage,
        format!(
            "'{source_name}' does not contain a macOS .app bundle, Electron app.asar, JVM .jar, or native executable with discoverable REST routes"
        ),
    )
    .with_hint(
        "Provide a macOS .app.zip, Electron app.asar, JVM .jar/.war, or archive containing an ELF/PE/Mach-O executable",
    ))
}

fn scan_generic_zip_directory(
    source_name: &str,
    bytes: &[u8],
    dir: &[ZipEntryMeta],
    policy: PolicyMode,
) -> Result<(MacosAppReport, Option<AsarReport>, Option<NativeBinaryReport>), ToolError> {
    let mut asar_report: Option<AsarReport> = None;
    let mut origins = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut detected_format: Option<String> = None;
    let mut detected_executable: Option<String> = None;
    let mut auth_detected = AuthFlow::None;
    let mut scanned_any_payload = false;

    // 1. Scan any embedded `app.asar` (e.g. Windows/Linux Electron zip `resources/app.asar`).
    if let Some(asar_meta) = dir.iter().find(|m| {
        let lower = normalize_zip_entry_name(&m.name).to_ascii_lowercase();
        !is_ignored_macos_zip_path(&lower) && (lower == "app.asar" || lower.ends_with("/app.asar"))
    }) && let Some(payload) = extract_zip_entry(bytes, asar_meta, MAX_MACOS_ZIP_ASAR_BYTES)
        && let Ok(rep) = inspect_electron_asar_bytes(&asar_meta.name, &payload, policy)
    {
        scanned_any_payload = true;
        detected_executable = Some(normalize_zip_entry_name(&asar_meta.name));
        asar_report = Some(rep);
    }

    // 2. Scan embedded `.jar` / `.war` files (up to 12, prioritizing JARs matching the archive name).
    let app_token = source_name
        .rsplit('/')
        .next()
        .unwrap_or(source_name)
        .split(['-', '_', '.'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut jar_metas: Vec<(u8, &ZipEntryMeta)> = dir
        .iter()
        .filter_map(|m| {
            let lower = normalize_zip_entry_name(&m.name).to_ascii_lowercase();
            if is_ignored_macos_zip_path(&lower)
                || !(lower.ends_with(".jar") || lower.ends_with(".war"))
                || m.uncomp_size > MAX_MACOS_ZIP_BINARY_BYTES as u64
            {
                return None;
            }
            let fname = lower.rsplit('/').next().unwrap_or(&lower);
            let rank = if app_token.len() >= 3 && fname.contains(&app_token) {
                0u8
            } else if fname.starts_with("org.eclipse.")
                || fname.starts_with("javax.")
                || fname.starts_with("jakarta.")
                || fname.starts_with("com.sun.")
                || fname.starts_with("com.ibm.icu")
                || fname.starts_with("org.apache.")
            {
                2u8
            } else {
                1u8
            };
            Some((rank, m))
        })
        .collect();
    jar_metas.sort_by_key(|&(rank, m)| (rank, Reverse(m.uncomp_size), m.name.as_str()));
    for (_, jm) in jar_metas.into_iter().take(12) {
        if endpoints.len() >= 32 {
            break;
        }
        if let Some(payload) = extract_zip_entry(bytes, jm, MAX_MACOS_ZIP_BINARY_BYTES)
            && let Ok(jvm) = inspect_jvm_archive_bytes(&jm.name, &payload, policy)
        {
            scanned_any_payload = true;
            if detected_format.is_none() {
                detected_format = Some(jvm.format);
                detected_executable = Some(normalize_zip_entry_name(&jm.name));
            }
            if auth_detected == AuthFlow::None && jvm.auth_detected != AuthFlow::None {
                auth_detected = jvm.auth_detected;
            }
            origins.extend(jvm.origins);
            endpoints.extend(jvm.endpoints);
        }
    }

    // 3. Scan embedded native executables (ELF / PE / Mach-O), prioritized by `.exe` / extensionless + size.
    let mut bin_candidates: Vec<(u8, u64, &ZipEntryMeta)> = dir
        .iter()
        .filter_map(|m| {
            let norm = normalize_zip_entry_name(&m.name);
            let prio = is_candidate_archive_binary_path(&norm)?;
            if m.uncomp_size < 64 || m.uncomp_size > MAX_MACOS_ZIP_BINARY_BYTES as u64 {
                return None;
            }
            Some((prio, m.uncomp_size, m))
        })
        .collect();
    bin_candidates.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.name.cmp(&b.2.name))
    });

    let mut tauri_commands = BTreeSet::new();
    let mut binaries_scanned = 0usize;
    for (_, _, bm) in bin_candidates {
        if binaries_scanned >= MAX_ARCHIVE_NATIVE_BINARIES {
            break;
        }
        let Some(payload) = extract_zip_entry(bytes, bm, MAX_MACOS_ZIP_BINARY_BYTES) else {
            continue;
        };
        let Some(fmt) = detect_native_binary_format(&payload) else {
            continue;
        };
        binaries_scanned += 1;
        scanned_any_payload = true;
        if let Ok(native) = inspect_native_binary_bytes(&bm.name, &payload, policy) {
            if detected_format.is_none() {
                detected_format = Some(fmt.to_string());
                detected_executable = Some(normalize_zip_entry_name(&bm.name));
            }
            if auth_detected == AuthFlow::None && native.auth_detected != AuthFlow::None {
                auth_detected = native.auth_detected;
            }
            origins.extend(native.origins);
            endpoints.extend(native.endpoints);
            tauri_commands.extend(native.tauri_commands);
        }
    }

    // 4. Fallback for script/web-bundle zip packages (`.vsix` VS Code extensions, `.whl` Python
    // wheels, `.nupkg` NuGet/Squirrel packages, or web-asset `.zip` bundles) when no native
    // binary, ASAR, or JAR endpoints were discovered.
    if !scanned_any_payload || (endpoints.is_empty() && asar_report.is_none()) {
        let mut script_metas: Vec<&ZipEntryMeta> = dir
            .iter()
            .filter(|m| {
                let lower = normalize_zip_entry_name(&m.name).to_ascii_lowercase();
                !is_ignored_macos_zip_path(&lower)
                    && !lower.contains("node_modules/")
                    && !lower.contains(".test.")
                    && !lower.contains(".spec.")
                    && (lower.ends_with(".js")
                        || lower.ends_with(".mjs")
                        || lower.ends_with(".cjs")
                        || lower.ends_with(".py"))
                    && (64..=4 * 1024 * 1024).contains(&m.uncomp_size)
            })
            .collect();
        script_metas.sort_by_key(|m| (Reverse(m.uncomp_size), m.name.as_str()));

        let mut script_routes = BTreeSet::new();
        let mut script_ipc = BTreeSet::new();
        let mut script_auth_hints = BTreeSet::new();
        let mut script_bytes = 0usize;
        let mut first_script: Option<String> = None;

        for sm in script_metas.into_iter().take(24) {
            if script_bytes >= 12 * 1024 * 1024 {
                break;
            }
            let Some(payload) = extract_zip_entry(bytes, sm, 4 * 1024 * 1024) else {
                continue;
            };
            script_bytes = script_bytes.saturating_add(payload.len());
            let norm = normalize_zip_entry_name(&sm.name);
            if first_script.is_none() {
                first_script = Some(norm.clone());
            }
            let text = String::from_utf8_lossy(&payload);
            if norm.to_ascii_lowercase().ends_with(".py") {
                scan_native_binary_ascii_run(&text, &mut origins, &mut endpoints);
            } else {
                scan_electron_js(&text, &mut script_ipc, &mut script_routes);
            }
            scan_native_auth_hints(&text, &mut script_auth_hints);
        }

        if !script_routes.is_empty() {
            let route_vec: Vec<String> = script_routes.iter().cloned().collect();
            origins.extend(extract_clean_desktop_origins(&route_vec));
            for route in &route_vec {
                if let Some(norm) = normalize_desktop_api_route(route) {
                    endpoints.insert(norm);
                }
            }
        }
        if !endpoints.is_empty() {
            scanned_any_payload = true;
            if detected_format.is_none() {
                detected_format = Some("script-zip".to_string());
                detected_executable = first_script;
            }
            if auth_detected == AuthFlow::None {
                let origins_tmp: Vec<String> = origins.iter().take(32).cloned().collect();
                let eps_tmp: Vec<String> = endpoints
                    .iter()
                    .take(MAX_NATIVE_BINARY_ENDPOINTS)
                    .cloned()
                    .collect();
                let base_tmp = select_native_base_url(source_name, source_name, &origins_tmp);
                auth_detected = infer_native_auth_flow(
                    source_name,
                    &base_tmp,
                    &script_auth_hints,
                    &eps_tmp,
                    &origins_tmp,
                );
            }
        }
    }

    if !scanned_any_payload {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "'{source_name}' does not contain a recognized macOS .app bundle, Electron app.asar, JVM .jar, script bundle, or ELF/PE/Mach-O executable"
            ),
        )
        .with_hint(
            "Provide a macOS .app.zip, Electron app.asar, JVM .jar/.war, .vsix/.whl/.nupkg, or archive containing an ELF/PE/Mach-O executable",
        ));
    }

    let tauri_vec: Vec<String> = tauri_commands
        .iter()
        .take(MAX_TAURI_COMMANDS)
        .cloned()
        .collect();

    let mut api_routes = BTreeSet::new();
    let mut ipc_channels = Vec::new();
    let has_electron_asar = asar_report.is_some();
    if let Some(asar) = &asar_report {
        ipc_channels = asar.ipc_channels.clone();
        for r in &asar.api_routes {
            api_routes.insert(r.clone());
        }
    }
    for o in origins.iter().take(32) {
        api_routes.insert(o.clone());
    }
    for ep in endpoints.iter().take(MAX_NATIVE_BINARY_ENDPOINTS) {
        api_routes.insert(ep.clone());
    }

    let native_report = detected_format.map(|format| NativeBinaryReport {
        format,
        origins: origins.iter().take(32).cloned().collect(),
        endpoints: endpoints
            .iter()
            .take(MAX_NATIVE_BINARY_ENDPOINTS)
            .cloned()
            .collect(),
        auth_detected: auth_detected.clone(),
        tauri_commands: tauri_vec.clone(),
        ipc_channels: ipc_channels.clone(),
    });

    let app_name = source_name
        .rsplit('/')
        .next()
        .unwrap_or(source_name)
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .map(String::from);

    let report = MacosAppReport {
        app_name,
        bundle_id: None,
        version: None,
        executable: detected_executable,
        url_schemes: Vec::new(),
        sdef_files: Vec::new(),
        sdef_commands: Vec::new(),
        has_electron_asar,
        ipc_channels,
        tauri_commands: tauri_vec,
        api_routes: api_routes.into_iter().collect(),
        entries_count: dir.len(),
        auth_detected,
    };

    Ok((report, asar_report, native_report))
}

enum TarScanResult {
    MacosBundle(MacosBundleParts<'static>),
    Generic {
        report: Box<MacosAppReport>,
        asar_report: Option<AsarReport>,
        native_report: Option<NativeBinaryReport>,
    },
}

fn scan_tar_gz_archive(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<TarScanResult, ToolError> {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut gz = GzDecoder::new(bytes);
        scan_tar_reader(source_name, &mut gz, policy)
    } else if bytes.len() >= 4 && bytes[0..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        scan_tar_zst_archive(source_name, bytes, policy)
    } else if bytes.len() >= 6 && bytes[0..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
        scan_tar_xz_archive(source_name, bytes, policy)
    } else if bytes.len() >= 3 && &bytes[0..3] == b"BZh" {
        scan_tar_bz2_archive(source_name, bytes, policy)
    } else if bytes.len() >= 512 && &bytes[257..262] == b"ustar" {
        let mut cursor = std::io::Cursor::new(bytes);
        scan_tar_reader(source_name, &mut cursor, policy)
    } else {
        Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "'{source_name}' is not a valid tar archive (expected .tar.gz/.tgz/.crate/.gem, .tar.xz/.txz, .tar.zst/.tzst, or .tar.bz2/.tbz2)"
            ),
        ))
    }
}

fn scan_tar_reader<R: Read>(
    source_name: &str,
    mut gz: &mut R,
    policy: PolicyMode,
) -> Result<TarScanResult, ToolError> {
    let mut total_read = 0usize;
    let mut entries_count = 0usize;

    // Potential macOS .app bundle parts
    let mut best_info_plist: Option<(usize, String, Vec<u8>)> = None;
    let mut sdef_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut app_asar_entry: Option<(String, Vec<u8>)> = None;
    let mut app_macho_entries: Vec<(usize, String, Vec<u8>)> = Vec::new();

    // Generic archive payloads
    let mut generic_asar: Option<AsarReport> = None;
    let mut origins = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut tauri_commands = BTreeSet::new();
    let mut detected_format: Option<String> = None;
    let mut detected_executable: Option<String> = None;
    let mut auth_detected = AuthFlow::None;
    let mut scanned_binaries = 0usize;
    let mut scanned_jars = 0usize;
    let mut web_js_scanned = 0usize;
    let mut web_js_bytes = 0usize;
    let mut web_js_routes = BTreeSet::new();
    let mut web_js_ipc = BTreeSet::new();
    let mut web_js_auth_hints = BTreeSet::new();
    let mut first_web_js: Option<String> = None;
    let mut scanned_any_generic = false;

    // PAX & GNU LongName state
    let mut pax_global_path: Option<String> = None;
    let mut pax_next_path: Option<String> = None;
    let mut pax_next_size: Option<u64> = None;
    let mut gnu_long_name: Option<String> = None;

    let mut header = [0u8; 512];
    loop {
        if total_read.checked_add(512).is_none_or(|n| n > MAX_TAR_STREAM_BYTES) {
            break;
        }
        if !read_tar_block(&mut gz, &mut header)? {
            break;
        }
        total_read += 512;

        if header.iter().all(|&b| b == 0) {
            // End-of-archive zero block
            break;
        }

        let raw_size = parse_tar_size(&header[124..136]).ok_or_else(|| {
            ToolError::new(
                ErrorKind::Usage,
                format!("'{source_name}' contains a malformed tar header size field"),
            )
        })?;
        let typeflag = header[156];

        // PAX extended header ('x' = next file, 'g' = global)
        if typeflag == b'x' || typeflag == b'g' {
            let capped = usize::try_from(raw_size).unwrap_or(usize::MAX);
            if capped <= 64 * 1024
                && total_read.checked_add(capped).is_some_and(|n| n <= MAX_TAR_STREAM_BYTES)
            {
                let mut pax_buf = vec![0u8; capped];
                if read_exact_tar_payload(&mut gz, &mut pax_buf)? {
                    total_read += capped;
                    let (p_path, p_size) = parse_pax_records(&pax_buf);
                    if typeflag == b'x' {
                        if p_path.is_some() {
                            pax_next_path = p_path;
                        }
                        if p_size.is_some() {
                            pax_next_size = p_size;
                        }
                    } else if p_path.is_some() {
                        pax_global_path = p_path;
                    }
                } else {
                    break;
                }
            } else {
                if !skip_tar_bytes(&mut gz, raw_size, &mut total_read)? {
                    break;
                }
            }
            let pad = (512 - (raw_size % 512)) % 512;
            if pad > 0 && !skip_tar_bytes(&mut gz, pad, &mut total_read)? {
                break;
            }
            continue;
        }

        // GNU LongName ('L')
        if typeflag == b'L' {
            let capped = usize::try_from(raw_size).unwrap_or(usize::MAX);
            if capped <= 64 * 1024
                && total_read.checked_add(capped).is_some_and(|n| n <= MAX_TAR_STREAM_BYTES)
            {
                let mut name_buf = vec![0u8; capped];
                if read_exact_tar_payload(&mut gz, &mut name_buf)? {
                    total_read += capped;
                    while name_buf.last() == Some(&0) {
                        name_buf.pop();
                    }
                    gnu_long_name = Some(String::from_utf8_lossy(&name_buf).into_owned());
                } else {
                    break;
                }
            } else if !skip_tar_bytes(&mut gz, raw_size, &mut total_read)? {
                break;
            }
            let pad = (512 - (raw_size % 512)) % 512;
            if pad > 0 && !skip_tar_bytes(&mut gz, pad, &mut total_read)? {
                break;
            }
            continue;
        }

        let entry_size = pax_next_size.take().unwrap_or(raw_size);
        let entry_name = pax_next_path
            .take()
            .or_else(|| gnu_long_name.take())
            .or_else(|| pax_global_path.clone())
            .unwrap_or_else(|| parse_ustar_name(&header));
        let norm = normalize_zip_entry_name(&entry_name);
        let lower = norm.to_ascii_lowercase();
        let is_regular_file = typeflag == b'0' || typeflag == 0;
        entries_count += 1;

        let mut consumed = false;
        if is_regular_file && !is_ignored_macos_zip_path(&norm) {
            let max_allowed = if (lower.ends_with(".app/contents/info.plist")
                && !is_nested_macos_subbundle(&lower))
                || (lower.ends_with(".sdef") && lower.contains(".app/contents/resources/"))
            {
                Some(MAX_MACOS_ZIP_TEXT_BYTES)
            } else if (lower.ends_with(".app/contents/resources/app.asar")
                && !is_nested_macos_subbundle(&lower))
                || ((lower == "app.asar" || lower.ends_with("/app.asar"))
                    && generic_asar.is_none())
            {
                Some(MAX_MACOS_ZIP_ASAR_BYTES)
            } else if (is_top_level_macos_executable_path(&norm, &lower)
                && app_macho_entries.len() < 4)
                || ((lower.ends_with(".jar") || lower.ends_with(".war")) && scanned_jars < 4)
                || (is_candidate_archive_binary_path(&norm).is_some()
                    && entry_size >= 64
                    && scanned_binaries < MAX_ARCHIVE_NATIVE_BINARIES)
            {
                Some(MAX_MACOS_ZIP_BINARY_BYTES)
            } else if lower == "data.tar.gz"
                && (32..=32 * 1024 * 1024).contains(&entry_size)
                && !source_name.ends_with(":data.tar.gz")
            {
                Some(32 * 1024 * 1024)
            } else if (lower.ends_with(".js")
                || lower.ends_with(".mjs")
                || lower.ends_with(".cjs")
                || (lower.ends_with(".ts") && !lower.ends_with(".d.ts"))
                || lower.ends_with(".rs")
                || lower.ends_with(".go")
                || lower.ends_with(".rb")
                || lower.ends_with(".py"))
                && !lower.contains("node_modules/")
                && !lower.contains("/tests/")
                && !lower.contains("/test/")
                && !lower.contains("/spec/")
                && !lower.contains("/examples/")
                && !lower.contains(".test.")
                && !lower.contains(".spec.")
                && (64..=4 * 1024 * 1024).contains(&entry_size)
                && web_js_scanned < 48
                && web_js_bytes < 12 * 1024 * 1024
            {
                Some(4 * 1024 * 1024)
            } else {
                None
            };

            if let Some(limit) = max_allowed
                && let Ok(sz_usize) = usize::try_from(entry_size)
                && sz_usize <= limit
                && total_read.checked_add(sz_usize).is_some_and(|n| n <= MAX_TAR_STREAM_BYTES)
            {
                let mut payload = vec![0u8; sz_usize];
                if !read_exact_tar_payload(&mut gz, &mut payload)? {
                    break;
                }
                total_read += sz_usize;
                consumed = true;

                if lower == "data.tar.gz" && !source_name.ends_with(":data.tar.gz") {
                    let nested_name = format!("{source_name}:data.tar.gz");
                    if let Ok(nested) = scan_tar_gz_archive(&nested_name, &payload, policy) {
                        return Ok(nested);
                    }
                } else if lower.ends_with(".app/contents/info.plist")
                    && !is_nested_macos_subbundle(&lower)
                {
                    let depth = norm.matches('/').count();
                    if best_info_plist.as_ref().is_none_or(|(d, _, _)| depth < *d) {
                        best_info_plist = Some((depth, norm, payload));
                    }
                } else if lower.ends_with(".sdef") && lower.contains(".app/contents/resources/") {
                    sdef_entries.push((norm, payload));
                } else if lower.ends_with(".app/contents/resources/app.asar")
                    && !is_nested_macos_subbundle(&lower)
                    && app_asar_entry.is_none()
                {
                    app_asar_entry = Some((norm, payload));
                } else if is_top_level_macos_executable_path(&norm, &lower) {
                    let depth = norm.matches('/').count();
                    app_macho_entries.push((depth, norm, payload));
                } else if lower == "app.asar" || lower.ends_with("/app.asar") {
                    if let Ok(rep) = inspect_electron_asar_bytes(&norm, &payload, policy) {
                        scanned_any_generic = true;
                        detected_executable = Some(norm);
                        generic_asar = Some(rep);
                    }
                } else if lower.ends_with(".jar") || lower.ends_with(".war") {
                    scanned_jars += 1;
                    if let Ok(jvm) = inspect_jvm_archive_bytes(&norm, &payload, policy) {
                        scanned_any_generic = true;
                        if detected_format.is_none() {
                            detected_format = Some(jvm.format);
                            detected_executable = Some(norm);
                        }
                        if auth_detected == AuthFlow::None && jvm.auth_detected != AuthFlow::None {
                            auth_detected = jvm.auth_detected;
                        }
                        origins.extend(jvm.origins);
                        endpoints.extend(jvm.endpoints);
                    }
                } else if let Some(fmt) = detect_native_binary_format(&payload) {
                    scanned_binaries += 1;
                    scanned_any_generic = true;
                    if let Ok(native) = inspect_native_binary_bytes(&norm, &payload, policy) {
                        if detected_format.is_none() {
                            detected_format = Some(fmt.to_string());
                            detected_executable = Some(norm);
                        }
                        if auth_detected == AuthFlow::None
                            && native.auth_detected != AuthFlow::None
                        {
                            auth_detected = native.auth_detected;
                        }
                        origins.extend(native.origins);
                        endpoints.extend(native.endpoints);
                        tauri_commands.extend(native.tauri_commands);
                    }
                } else if lower.ends_with(".js")
                    || lower.ends_with(".mjs")
                    || lower.ends_with(".cjs")
                    || lower.ends_with(".ts")
                    || lower.ends_with(".rs")
                    || lower.ends_with(".go")
                    || lower.ends_with(".rb")
                    || lower.ends_with(".py")
                {
                    web_js_scanned += 1;
                    web_js_bytes = web_js_bytes.saturating_add(payload.len());
                    if first_web_js.is_none() {
                        first_web_js = Some(norm);
                    }
                    let text = String::from_utf8_lossy(&payload);
                    if lower.ends_with(".rs")
                        || lower.ends_with(".go")
                        || lower.ends_with(".rb")
                        || lower.ends_with(".py")
                    {
                        scan_native_binary_ascii_run(&text, &mut origins, &mut endpoints);
                    } else {
                        scan_electron_js(&text, &mut web_js_ipc, &mut web_js_routes);
                    }
                    scan_native_auth_hints(&text, &mut web_js_auth_hints);
                }
            }
        }

        if !consumed && entry_size > 0 && !skip_tar_bytes(&mut gz, entry_size, &mut total_read)? {
            break;
        }
        let pad = (512 - (entry_size % 512)) % 512;
        if pad > 0 && !skip_tar_bytes(&mut gz, pad, &mut total_read)? {
            break;
        }
    }

    if best_info_plist.is_some() || !sdef_entries.is_empty() || app_asar_entry.is_some() {
        sdef_entries.sort_by(|a, b| a.0.cmp(&b.0));
        app_macho_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        return Ok(TarScanResult::MacosBundle(MacosBundleParts {
            info_plist: best_info_plist.map(|(_, n, d)| (n, Cow::Owned(d))),
            sdef_entries: sdef_entries
                .into_iter()
                .map(|(n, d)| (n, Cow::Owned(d)))
                .collect(),
            asar_entry: app_asar_entry.map(|(n, d)| (n, Cow::Owned(d))),
            macho_entries: app_macho_entries
                .into_iter()
                .map(|(depth, n, d)| (depth, n, Cow::Owned(d)))
                .collect(),
            entries_count,
        }));
    }

    if !scanned_any_generic && (!web_js_routes.is_empty() || !endpoints.is_empty()) {
        let route_vec: Vec<String> = web_js_routes.iter().cloned().collect();
        origins.extend(extract_clean_desktop_origins(&route_vec));
        for route in &route_vec {
            if let Some(norm) = normalize_desktop_api_route(route) {
                endpoints.insert(norm);
            }
        }
        if !endpoints.is_empty() {
            scanned_any_generic = true;
            if detected_format.is_none() {
                detected_format = Some("web-bundle-tar".to_string());
                detected_executable = first_web_js;
            }
            if auth_detected == AuthFlow::None {
                let origins_tmp: Vec<String> = origins.iter().take(32).cloned().collect();
                let eps_tmp: Vec<String> = endpoints
                    .iter()
                    .take(MAX_NATIVE_BINARY_ENDPOINTS)
                    .cloned()
                    .collect();
                let base_tmp = select_native_base_url(source_name, source_name, &origins_tmp);
                auth_detected = infer_native_auth_flow(
                    source_name,
                    &base_tmp,
                    &web_js_auth_hints,
                    &eps_tmp,
                    &origins_tmp,
                );
            }
        }
    }

    if !scanned_any_generic {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "'{source_name}' does not contain a recognized macOS .app bundle, Electron app.asar, JVM .jar, web JS bundle, or ELF/PE/Mach-O executable"
            ),
        ));
    }

    let tauri_vec: Vec<String> = tauri_commands
        .iter()
        .take(MAX_TAURI_COMMANDS)
        .cloned()
        .collect();

    let mut api_routes = BTreeSet::new();
    let mut ipc_channels = Vec::new();
    let has_electron_asar = generic_asar.is_some();
    if let Some(asar) = &generic_asar {
        ipc_channels = asar.ipc_channels.clone();
        for r in &asar.api_routes {
            api_routes.insert(r.clone());
        }
    }
    for o in origins.iter().take(32) {
        api_routes.insert(o.clone());
    }
    for ep in endpoints.iter().take(MAX_NATIVE_BINARY_ENDPOINTS) {
        api_routes.insert(ep.clone());
    }

    let native_report = detected_format.map(|format| NativeBinaryReport {
        format,
        origins: origins.iter().take(32).cloned().collect(),
        endpoints: endpoints
            .iter()
            .take(MAX_NATIVE_BINARY_ENDPOINTS)
            .cloned()
            .collect(),
        auth_detected: auth_detected.clone(),
        tauri_commands: tauri_vec.clone(),
        ipc_channels: ipc_channels.clone(),
    });

    let app_name = source_name
        .rsplit('/')
        .next()
        .unwrap_or(source_name)
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .map(String::from);

    let report = MacosAppReport {
        app_name,
        bundle_id: None,
        version: None,
        executable: detected_executable,
        url_schemes: Vec::new(),
        sdef_files: Vec::new(),
        sdef_commands: Vec::new(),
        has_electron_asar,
        ipc_channels,
        tauri_commands: tauri_vec,
        api_routes: api_routes.into_iter().collect(),
        entries_count,
        auth_detected,
    };

    Ok(TarScanResult::Generic {
        report: Box::new(report),
        asar_report: generic_asar,
        native_report,
    })
}

fn read_tar_block<R: Read>(reader: &mut R, buf: &mut [u8; 512]) -> Result<bool, ToolError> {
    let mut filled = 0usize;
    while filled < 512 {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Ok(false),
            Ok(n) => filled += n,
            Err(e) => {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!("failed to decompress .tar.gz archive: {e}"),
                ));
            }
        }
    }
    Ok(true)
}

fn read_exact_tar_payload<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool, ToolError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Ok(false),
            Ok(n) => filled += n,
            Err(e) => {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!("failed to read .tar.gz entry payload: {e}"),
                ));
            }
        }
    }
    Ok(true)
}

fn skip_tar_bytes<R: Read>(
    reader: &mut R,
    mut to_skip: u64,
    total_read: &mut usize,
) -> Result<bool, ToolError> {
    let mut scratch = [0u8; 8192];
    while to_skip > 0 {
        let chunk = (to_skip as usize).min(scratch.len());
        if total_read.checked_add(chunk).is_none_or(|n| n > MAX_TAR_STREAM_BYTES) {
            return Ok(false);
        }
        match reader.read(&mut scratch[..chunk]) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                *total_read += n;
                to_skip -= n as u64;
            }
            Err(e) => {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!("failed to skip .tar.gz entry bytes: {e}"),
                ));
            }
        }
    }
    Ok(true)
}

fn parse_tar_size(field: &[u8]) -> Option<u64> {
    if field.is_empty() {
        return None;
    }
    // GNU base-256 binary size (high bit set on first byte)
    if field[0] & 0x80 != 0 {
        // Negative base-256 sizes (0xff...) are invalid for file sizes.
        if field[0] & 0x40 != 0 {
            return None;
        }
        let mut val = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = val.checked_mul(256)?.checked_add(u64::from(b))?;
        }
        return Some(val);
    }
    let trimmed = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<u8>>();
    let s = std::str::from_utf8(&trimmed).ok()?.trim();
    if s.is_empty() {
        return Some(0);
    }
    let mut val = 0u64;
    for b in s.bytes() {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        val = val.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

fn parse_ustar_name(header: &[u8; 512]) -> String {
    let name_bytes = &header[0..100];
    let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(100);
    let name = String::from_utf8_lossy(&name_bytes[..name_end]);

    // POSIX ustar prefix at bytes 345..500 when magic at 257..262 is "ustar"
    if &header[257..262] == b"ustar" {
        let prefix_bytes = &header[345..500];
        let prefix_end = prefix_bytes.iter().position(|&b| b == 0).unwrap_or(155);
        if prefix_end > 0 {
            let prefix = String::from_utf8_lossy(&prefix_bytes[..prefix_end]);
            return format!("{prefix}/{name}");
        }
    }
    name.into_owned()
}

fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<u64>) {
    let mut path = None;
    let mut size = None;
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp_rel) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len_str) = std::str::from_utf8(&data[pos..pos + sp_rel]) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len == 0 || pos.checked_add(rec_len).is_none_or(|end| end > data.len()) {
            break;
        }
        let rec_end = pos + rec_len;
        let kv_start = pos + sp_rel + 1;
        if kv_start < rec_end {
            let kv_slice = data[kv_start..rec_end].strip_suffix(b"\n").unwrap_or(&data[kv_start..rec_end]);
            if let Ok(kv) = std::str::from_utf8(kv_slice)
                && let Some((k, v)) = kv.split_once('=')
            {
                match k {
                    "path" => path = Some(v.to_string()),
                    "size" => {
                        if let Ok(sz) = v.parse::<u64>() {
                            size = Some(sz);
                        }
                    }
                    _ => {}
                }
            }
        }
        pos = rec_end;
    }
    (path, size)
}

/// Parses a JVM `.class` binary and returns all `CONSTANT_Utf8` (`tag == 1`) constant-pool strings.
///
/// Implements JVMS §4.1 / §4.4 safely in pure Rust with checked arithmetic, handling 2-slot
/// `CONSTANT_Long` (5) and `CONSTANT_Double` (6) entries accurately.
pub fn parse_jvm_class_utf8_strings(bytes: &[u8]) -> Vec<String> {
    if bytes.len() < 10 || bytes[0..4] != [0xca, 0xfe, 0xba, 0xbe] {
        return Vec::new();
    }
    let cp_count = usize::from(u16::from_be_bytes([bytes[8], bytes[9]]));
    if cp_count <= 1 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut pos = 10usize;
    let mut idx = 1usize;

    while idx < cp_count && pos < bytes.len() {
        let tag = bytes[pos];
        pos += 1;
        match tag {
            1 => {
                // CONSTANT_Utf8: u2 length + bytes
                let Some(len_slice) = bytes.get(pos..pos.saturating_add(2)) else {
                    break;
                };
                let str_len = usize::from(u16::from_be_bytes([len_slice[0], len_slice[1]]));
                pos += 2;
                let Some(end) = pos.checked_add(str_len) else {
                    break;
                };
                let Some(str_bytes) = bytes.get(pos..end) else {
                    break;
                };
                if let Ok(s) = std::str::from_utf8(str_bytes) {
                    out.push(s.to_string());
                } else {
                    out.push(String::from_utf8_lossy(str_bytes).into_owned());
                }
                pos = end;
            }
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => {
                // Integer, Float, Fieldref, Methodref, InterfaceMethodref, NameAndType, Dynamic, InvokeDynamic
                let Some(next) = pos.checked_add(4) else {
                    break;
                };
                pos = next;
            }
            5 | 6 => {
                // Long, Double (occupy two constant-pool indices!)
                let Some(next) = pos.checked_add(8) else {
                    break;
                };
                pos = next;
                idx += 1;
            }
            7 | 8 | 16 | 19 | 20 => {
                // Class, String, MethodType, Module, Package
                let Some(next) = pos.checked_add(2) else {
                    break;
                };
                pos = next;
            }
            15 => {
                // MethodHandle: u1 reference_kind + u2 reference_index
                let Some(next) = pos.checked_add(3) else {
                    break;
                };
                pos = next;
            }
            _ => break,
        }
        idx += 1;
    }

    out
}

fn is_jvm_zip_directory(dir: &[ZipEntryMeta]) -> bool {
    let mut has_manifest = false;
    let mut has_class = false;
    for meta in dir {
        let lower = normalize_zip_entry_name(&meta.name).to_ascii_lowercase();
        if lower == "meta-inf/manifest.mf" {
            has_manifest = true;
        } else if lower.ends_with(".class") {
            has_class = true;
        }
        if has_manifest && has_class {
            return true;
        }
    }
    has_class
}

/// Returns `true` when a JVM `.class` `CONSTANT_Utf8` string is an internal Java class/package
/// descriptor (e.g. `org/h2/api/ErrorCode`, `com/...`, `java/...`, `javax/...`, `(L...;)V`) or
/// a path whose final segment after `/api/` is a PascalCase class name without lowercase REST
/// segments.
fn is_jvm_internal_class_descriptor(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("ws://")
        || trimmed.starts_with("wss://")
        || trimmed.contains("://")
    {
        return false;
    }
    if !trimmed.contains('/') {
        return false;
    }
    // JVM method descriptors like `(Ljava/lang/String;)Lorg/foo/Bar;`
    if trimmed.starts_with('(') && trimmed.contains(")L") {
        return true;
    }
    // Internal JVM package prefixes (plain or array/object descriptor `[L...;`)
    let stripped = trimmed
        .trim_start_matches('[')
        .trim_start_matches('L');
    if !trimmed.contains(' ')
        && !trimmed.contains('?')
        && (stripped.starts_with("org/")
            || stripped.starts_with("com/")
            || stripped.starts_with("java/")
            || stripped.starts_with("javax/"))
    {
        return true;
    }
    // Reject paths whose final segment after `/api/` is a PascalCase class name with no lowercase
    // REST segments after `/api/` (e.g. `foo/api/ErrorCode` or `/api/ErrorCode`).
    if let Some((_, after_api)) = trimmed.split_once("/api/") {
        let clean_tail = after_api.trim_end_matches(';').trim_end_matches('/');
        let segs: Vec<&str> = clean_tail.split('/').filter(|seg| !seg.is_empty()).collect();
        if let Some(last) = segs.last() {
            let is_pascal_class = last.len() >= 2
                && last.as_bytes()[0].is_ascii_uppercase()
                && last
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
                && last.bytes().any(|b| b.is_ascii_lowercase());
            let has_lowercase_rest_seg = segs.iter().any(|seg| {
                seg.as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_lowercase)
            });
            if is_pascal_class && !has_lowercase_rest_seg {
                return true;
            }
        }
    }
    false
}

fn inspect_jvm_zip_directory(
    source_name: &str,
    bytes: &[u8],
    dir: &[ZipEntryMeta],
    _policy: PolicyMode,
) -> NativeBinaryReport {
    let mut origins = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut auth_hints = BTreeSet::new();
    let mut is_war = source_name.to_ascii_lowercase().ends_with(".war");

    // 1. Scan META-INF/MANIFEST.MF if present
    if let Some(mf) = dir.iter().find(|m| {
        normalize_zip_entry_name(&m.name).eq_ignore_ascii_case("meta-inf/manifest.mf")
    }) && let Some(payload) = extract_zip_entry(bytes, mf, MAX_MACOS_ZIP_TEXT_BYTES)
        && let Ok(text) = std::str::from_utf8(&payload)
    {
        for line in text.lines() {
            scan_native_binary_ascii_run(line, &mut origins, &mut endpoints);
            scan_native_auth_hints(line, &mut auth_hints);
        }
    }

    // 2. Scan `.class` constant-pool `CONSTANT_Utf8` entries
    let mut class_scanned = 0usize;
    for meta in dir {
        let norm = normalize_zip_entry_name(&meta.name);
        let lower = norm.to_ascii_lowercase();
        if lower.starts_with("web-inf/") {
            is_war = true;
        }
        if !lower.ends_with(".class") || meta.uncomp_size > MAX_JVM_CLASS_BYTES as u64 {
            continue;
        }
        if class_scanned >= MAX_JVM_CLASS_FILES {
            break;
        }
        class_scanned += 1;
        let Some(payload) = extract_zip_entry(bytes, meta, MAX_JVM_CLASS_BYTES) else {
            continue;
        };
        for s in parse_jvm_class_utf8_strings(&payload) {
            if s.len() >= 4 && !is_jvm_internal_class_descriptor(&s) {
                scan_native_binary_ascii_run(&s, &mut origins, &mut endpoints);
                scan_native_auth_hints(&s, &mut auth_hints);
            }
        }
    }

    // 3. Scan bounded nested `.jar` archives (Spring Boot `BOOT-INF/lib/*.jar`, WAR
    // `WEB-INF/lib/*.jar`, Eclipse OSGi `plugins/*.jar`) when top-level `.class` files yield
    // few endpoints.
    if endpoints.len() < 16 {
        let app_token = source_name
            .rsplit('/')
            .next()
            .unwrap_or(source_name)
            .split(['-', '_', '.'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut nested_jars: Vec<(u8, usize)> = dir
            .iter()
            .enumerate()
            .filter_map(|(idx, meta)| {
                let lower = normalize_zip_entry_name(&meta.name).to_ascii_lowercase();
                if !lower.ends_with(".jar") || meta.uncomp_size == 0 || meta.uncomp_size > 16 * 1024 * 1024 {
                    return None;
                }
                let fname = lower.rsplit('/').next().unwrap_or(&lower);
                let rank = if app_token.len() >= 3 && fname.contains(&app_token) {
                    0u8
                } else if fname.starts_with("org.eclipse.")
                    || fname.starts_with("javax.")
                    || fname.starts_with("jakarta.")
                    || fname.starts_with("com.sun.")
                    || fname.starts_with("org.apache.commons.")
                    || fname.starts_with("slf4j")
                    || fname.starts_with("logback")
                    || fname.starts_with("guava")
                    || fname.starts_with("jackson-")
                {
                    2u8
                } else {
                    1u8
                };
                Some((rank, idx))
            })
            .collect();
        nested_jars.sort_by_key(|&(rank, idx)| (rank, idx));

        let mut nested_classes_scanned = 0usize;
        for &(_, jar_idx) in nested_jars.iter().take(16) {
            if endpoints.len() >= 32 || nested_classes_scanned >= MAX_JVM_CLASS_FILES {
                break;
            }
            let Some(jar_meta) = dir.get(jar_idx) else {
                continue;
            };
            let Some(jar_bytes) = extract_zip_entry(bytes, jar_meta, 16 * 1024 * 1024) else {
                continue;
            };
            let Ok(inner_dir) = parse_zip_directory(&jar_meta.name, &jar_bytes) else {
                continue;
            };
            for inner_meta in &inner_dir {
                if nested_classes_scanned >= MAX_JVM_CLASS_FILES {
                    break;
                }
                let lower = normalize_zip_entry_name(&inner_meta.name).to_ascii_lowercase();
                if !lower.ends_with(".class") || inner_meta.uncomp_size > MAX_JVM_CLASS_BYTES as u64 {
                    continue;
                }
                nested_classes_scanned += 1;
                let Some(payload) = extract_zip_entry(&jar_bytes, inner_meta, MAX_JVM_CLASS_BYTES) else {
                    continue;
                };
                for s in parse_jvm_class_utf8_strings(&payload) {
                    if s.len() >= 4 && !is_jvm_internal_class_descriptor(&s) {
                        scan_native_binary_ascii_run(&s, &mut origins, &mut endpoints);
                        scan_native_auth_hints(&s, &mut auth_hints);
                    }
                }
            }
        }
    }

    filter_source_specific_noise(source_name, &mut endpoints);

    let origins_vec: Vec<String> = origins.into_iter().take(32).collect();
    let endpoints_vec: Vec<String> = endpoints
        .into_iter()
        .take(MAX_NATIVE_BINARY_ENDPOINTS)
        .collect();
    let base_url = select_native_base_url(source_name, source_name, &origins_vec);
    let auth_detected = infer_native_auth_flow(
        source_name,
        &base_url,
        &auth_hints,
        &endpoints_vec,
        &origins_vec,
    );

    NativeBinaryReport {
        format: if is_war { "jvm-war" } else { "jvm-jar" }.to_string(),
        origins: origins_vec,
        endpoints: endpoints_vec,
        auth_detected,
        tauri_commands: Vec::new(),
        ipc_channels: Vec::new(),
    }
}

fn enforce_macos_app_zip_policy(policy: PolicyMode) -> Result<(), ToolError> {
    if policy == PolicyMode::CleanRoom {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            "inspecting 'macos-app-zip' artifacts is refused in clean-room mode",
        )
        .with_hint(
            "Only inspect macOS app bundles you own or are authorized to examine; pass --policy authorized-deep",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pure-Rust Native Binary (ELF / PE / Mach-O) API Inspection & Synthesis
// ---------------------------------------------------------------------------

/// Detects whether `bytes` starts with a valid ELF, PE (Windows `.exe`/`.dll`), or Mach-O
/// (32-bit, 64-bit, or Universal/Fat) native executable header.
pub fn detect_native_binary_format(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 4 {
        return None;
    }

    // 1. ELF (`\x7fELF`)
    if &bytes[0..4] == b"\x7fELF" {
        return Some("elf");
    }

    // 2. Mach-O (thin 32/64-bit LE/BE and universal/fat BE/LE)
    let magic_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if matches!(
        magic_be,
        0xfeed_face | 0xcefa_edfe | 0xfeed_facf | 0xcffa_edfe | 0xcafe_babe | 0xbeba_feca
    ) {
        return Some("macho");
    }

    // 3. PE (`MZ` DOS header + valid `e_lfanew` pointing to `PE\0\0`)
    if bytes.len() >= 64
        && &bytes[0..2] == b"MZ"
        && let Some(e_lfanew) = read_u32_le(bytes, 0x3c)
        && let Ok(pe_off) = usize::try_from(e_lfanew)
        && bytes.get(pe_off..pe_off.saturating_add(4)) == Some(b"PE\0\0")
    {
        return Some("pe");
    }

    None
}

/// PyInstaller CArchive magic cookie (`MEI\x0c\x0b\x0a\x0b\x0e`).
const PYINSTALLER_MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

/// Auxiliary/dev localhost ports deprioritized when selecting a primary `base_url` if a better
/// candidate exists: Vite dev (`:1420`), HTTP proxy (`:3128`), OTLP (`:4317`), Nomad (`:4646`), Ollama (`:11434`).
const DEPRIORITIZED_LOCALHOST_PORTS: &[u16] = &[1420, 3128, 4317, 4646, 11434];

/// Third-party SDK/doc/license and bundled root CA (AIA/CRL/OCSP) hosts deprioritized in
/// `select_native_base_url` when another origin exists.
const DEPRIORITIZED_NATIVE_HOSTS: &[&str] = &[
    "amazonaws.com",
    "agentskills.io",
    "artlibre.org",
    "babeljs.io",
    "comodoca.com",
    "creativecommons.org",
    "digicert.com",
    "entrust.net",
    "globalsign.com",
    "identrust.com",
    "idpf.org",
    "ietf.org",
    "letsencrypt.org",
    "mozilla.org",
    "netlock.hu",
    "reactjs.org",
    "readthedocs.io",
    "readthedocs.org",
    "rfc-editor.org",
    "sectigo.com",
    "typescriptlang.org",
    "usertrust.com",
    "verisign.com",
    "vitejs.dev",
    "vuejs.org",
    "w3.org",
    "webpack.js.org",
];

fn is_deprioritized_native_host(host: &str) -> bool {
    if host.starts_with("aia.")
        || host.starts_with("aia1.")
        || host.starts_with("aia2.")
        || host.starts_with("crl.")
        || host.starts_with("ocsp.")
    {
        return true;
    }
    DEPRIORITIZED_NATIVE_HOSTS
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

/// Inspects a native ELF, PE, or Mach-O binary under `AuthorizedDeep` policy.
///
/// Performs a bounded, zero-unsafe scan of printable ASCII string runs (handling both
/// NUL-terminated C/C++/Rust/Swift binaries, Go packed `.rodata` string tables, Tauri v1/v2
/// `#[tauri::command]` `__cmd__*` symbols & embedded frontend assets, and embedded
/// PyInstaller `MEI\x0c\x0b\x0a\x0b\x0e` zlib CArchives) while filtering compiler, runtime,
/// stdlib, XML/W3C, license, and machine-code noise.
pub fn inspect_native_binary_bytes(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<NativeBinaryReport, ToolError> {
    if policy == PolicyMode::CleanRoom {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            "inspecting 'native-binary' artifacts is refused in clean-room mode",
        )
        .with_hint(
            "Only inspect native binaries you own or are authorized to examine; pass --policy authorized-deep",
        ));
    }

    let format = detect_native_binary_format(bytes).ok_or_else(|| {
        ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is not a recognized ELF, PE, or Mach-O native binary"),
        )
        .with_hint("Provide an ELF, Windows PE (.exe/.dll), or macOS Mach-O executable")
    })?;

    let scan_slice = if bytes.len() > MAX_NATIVE_BINARY_SCAN_BYTES {
        &bytes[..MAX_NATIVE_BINARY_SCAN_BYTES]
    } else {
        bytes
    };

    let mut origins = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut auth_hints = BTreeSet::new();
    let mut tauri_commands = BTreeSet::new();

    let check_pyinstaller = matches!(format, "elf" | "pe");
    let (has_tauri_marker, has_pyinstaller) = scan_native_binary_fused(
        scan_slice,
        true,
        check_pyinstaller,
        &mut origins,
        &mut endpoints,
        &mut auth_hints,
    );

    // Detect Tauri v1/v2 markers, `__cmd__<name>` symbols, `invoke(...)` calls, and recover
    // embedded compressed frontend assets when Tauri markers are present.
    let has_tauri = if has_tauri_marker {
        scan_tauri_bytes_inner(scan_slice, false, true, &mut tauri_commands)
    } else {
        false
    };
    if has_tauri {
        scan_embedded_compressed_streams(
            scan_slice,
            MAX_EMBEDDED_TOTAL_DECOMPRESSED_BYTES,
            |chunk| {
                scan_printable_ascii_bytes(chunk, &mut origins, &mut endpoints, &mut auth_hints);
                scan_tauri_bytes_with_marker(chunk, true, &mut tauri_commands);
            },
        );
    }

    // Detect PyInstaller CArchive cookie (`MEI\x0c\x0b\x0a\x0b\x0e`) near the tail of ELF/PE
    // binaries and scan zlib-compressed CArchive entries when present.
    if has_pyinstaller {
        scan_pyinstaller_carchive(scan_slice, &mut origins, &mut endpoints, &mut auth_hints);
    }

    filter_source_specific_noise(source_name, &mut endpoints);

    let origins_vec: Vec<String> = origins.into_iter().take(32).collect();
    let endpoints_vec: Vec<String> = endpoints
        .into_iter()
        .take(MAX_NATIVE_BINARY_ENDPOINTS)
        .collect();
    let tauri_vec: Vec<String> = tauri_commands
        .into_iter()
        .take(MAX_TAURI_COMMANDS)
        .collect();
    let base_url = select_native_base_url(source_name, source_name, &origins_vec);
    let auth_detected = infer_native_auth_flow(
        source_name,
        &base_url,
        &auth_hints,
        &endpoints_vec,
        &origins_vec,
    );

    Ok(NativeBinaryReport {
        format: format.to_string(),
        origins: origins_vec,
        endpoints: endpoints_vec,
        auth_detected,
        tauri_commands: tauri_vec,
        ipc_channels: Vec::new(),
    })
}

#[derive(Default)]
struct FxHasher(u64);

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.0;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            h = (h.rotate_left(5) ^ u64::from_ne_bytes(*chunk)).wrapping_mul(K);
        }
        if !rem.is_empty() {
            let mut tail = 0u64;
            for &b in rem {
                tail = (tail << 8) | u64::from(b);
            }
            h = (h.rotate_left(5) ^ tail).wrapping_mul(K);
        }
        self.0 = h;
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(K);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

type FxBuildHasher = std::hash::BuildHasherDefault<FxHasher>;

#[inline]
fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

/// Returns a bitmask with bit 7 set in each byte lane of `w` (little-endian) that is NOT
/// printable ASCII (`0x20..=0x7e`). Every byte lane is computed independently with zero
/// cross-lane borrow or carry, so:
/// - `(mask.trailing_zeros() >> 3)` is the exact offset of the first non-printable byte (forward),
/// - `(mask.leading_zeros() >> 3)` is the exact count of trailing printable bytes (backward).
#[inline(always)]
fn non_printable_mask_u64(w: u64) -> u64 {
    const HI: u64 = 0x8080_8080_8080_8080;
    const LO: u64 = 0x2020_2020_2020_2020;
    const ONE: u64 = 0x0101_0101_0101_0101;
    let low7 = w & !HI;
    let below_20 = ((low7 | HI).wrapping_sub(LO) ^ HI) & HI;
    let is_7f = low7.wrapping_add(ONE) & HI;
    (w & HI) | below_20 | is_7f
}

#[inline(always)]
fn expand_printable_ascii_bounds(bytes: &[u8], pivot: usize) -> (usize, usize) {
    let mut start = pivot;
    // Fast-path: leading-`/` routes (e.g. `/api/v1/...`) have a NUL immediately before `pivot`.
    if start > 0 && is_printable_ascii(bytes[start - 1]) {
        start -= 1;
        while start >= 8 {
            let s = start - 8;
            let w = u64::from_le_bytes([
                bytes[s],
                bytes[s + 1],
                bytes[s + 2],
                bytes[s + 3],
                bytes[s + 4],
                bytes[s + 5],
                bytes[s + 6],
                bytes[s + 7],
            ]);
            let mask = non_printable_mask_u64(w);
            if mask == 0 {
                start = s;
            } else {
                start -= (mask.leading_zeros() >> 3) as usize;
                break;
            }
        }
        if start < 8 {
            while start > 0 && is_printable_ascii(bytes[start - 1]) {
                start -= 1;
            }
        }
    }

    // Forward expansion using slice::as_chunks::<8>() (no per-byte bounds checks) +
    // branchless trailing_zeros() to pinpoint the exact terminating byte in 1 instruction.
    let mut end = pivot + 1;
    let (chunks, rem) = bytes[end..].as_chunks::<8>();
    let mut hit_terminator = false;
    for chunk in chunks {
        let mask = non_printable_mask_u64(u64::from_le_bytes(*chunk));
        if mask != 0 {
            end += (mask.trailing_zeros() >> 3) as usize;
            hit_terminator = true;
            break;
        }
        end += 8;
    }
    if !hit_terminator {
        for &b in rem {
            if is_printable_ascii(b) {
                end += 1;
            } else {
                break;
            }
        }
    }
    (start, end)
}

#[inline]
fn slice_contains_oauth_endpoint_ci(slice: &[u8]) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = memchr::memchr(b'/', &slice[pos..]) {
        let slash = pos + rel;
        let rest = &slice[slash + 1..];
        if rest.len() >= 11 && rest[..5].eq_ignore_ascii_case(b"oauth") {
            let tail = &rest[5..];
            let after_ver = tail.strip_prefix(b"2").unwrap_or(tail);
            if (after_ver.len() >= 10 && after_ver[..10].eq_ignore_ascii_case(b"/authorize"))
                || (after_ver.len() >= 6 && after_ver[..6].eq_ignore_ascii_case(b"/token"))
            {
                return true;
            }
        }
        pos = slash + 1;
    }
    false
}

/// AVX2 Teddy Aho-Corasick prefilter for the 3 lowercase/underscore Tauri marker prefixes
/// (`__cmd__`, `ipc`, `tauri`). Uses `MatchKind::LeftmostFirst` so Teddy SIMD is always enabled.
static TAURI_LOW_AC: std::sync::LazyLock<Option<aho_corasick::AhoCorasick>> =
    std::sync::LazyLock::new(|| {
        aho_corasick::AhoCorasickBuilder::new()
            .match_kind(aho_corasick::MatchKind::LeftmostFirst)
            .build([b"__cmd__".as_slice(), b"ipc".as_slice(), b"tauri".as_slice()])
            .ok()
    });

static F_BEARER_SPACE: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
    std::sync::LazyLock::new(|| memchr::memmem::Finder::new(b"Bearer "));

#[derive(Default)]
struct NativeAuthFlags {
    has_gotify: bool,
    has_syncthing: bool,
    has_x_api_key: bool,
    has_auth_token: bool,
    has_api_key: bool,
    has_bearer: bool,
    has_auth_word: bool,
    has_basic: bool,
    has_auth_code: bool,
    has_oauth2: bool,
}

impl NativeAuthFlags {
    #[inline]
    fn merge(&mut self, other: &Self) {
        self.has_gotify |= other.has_gotify;
        self.has_syncthing |= other.has_syncthing;
        self.has_x_api_key |= other.has_x_api_key;
        self.has_auth_token |= other.has_auth_token;
        self.has_api_key |= other.has_api_key;
        self.has_bearer |= other.has_bearer;
        self.has_auth_word |= other.has_auth_word;
        self.has_basic |= other.has_basic;
        self.has_auth_code |= other.has_auth_code;
        self.has_oauth2 |= other.has_oauth2;
    }

    fn insert_into(&self, auth_hints: &mut BTreeSet<String>) {
        if self.has_gotify {
            auth_hints.insert("header:X-Gotify-Key".to_string());
        }
        if self.has_syncthing {
            auth_hints.insert("header:X-Syncthing-API-Key".to_string());
        }
        if self.has_x_api_key {
            auth_hints.insert("header:X-API-Key".to_string());
        }
        if self.has_auth_token {
            auth_hints.insert("header:X-Auth-Token".to_string());
        }
        if self.has_api_key {
            auth_hints.insert("header:api-key".to_string());
        }
        if self.has_bearer {
            auth_hints.insert("bearer".to_string());
        }
        if self.has_basic {
            auth_hints.insert("basic".to_string());
        }
        if self.has_oauth2 {
            auth_hints.insert("oauth2".to_string());
        }
    }

    #[inline]
    fn all_byte_hints_found(&self) -> bool {
        self.has_gotify
            && self.has_syncthing
            && self.has_x_api_key
            && self.has_auth_token
            && self.has_api_key
            && self.has_bearer
            && self.has_auth_word
            && self.has_basic
            && self.has_auth_code
    }
}

struct NativeRegionScanResult {
    origins: BTreeSet<String>,
    endpoints: BTreeSet<String>,
    auth_flags: NativeAuthFlags,
    has_tauri_marker: bool,
    has_pyinstaller: bool,
}

/// Checks `bytes` for the 3 lowercase/underscore Tauri marker families (`__cmd__`, `ipc://localhost` /
/// `ipc.localhost`, and `tauri://` / `tauri::ipc` / `tauri_plugin_` / `tauri_runtime` / `@tauri-apps/`)
/// in a single AVX2 Teddy pass.
#[inline]
fn has_tauri_low_marker_bytes(bytes: &[u8]) -> bool {
    let Some(ac) = TAURI_LOW_AC.as_ref() else {
        return false;
    };
    for m in ac.find_iter(bytes) {
        let pos = m.start();
        let rest = &bytes[pos..];
        match m.pattern().as_usize() {
            0 => return true, // `__cmd__`
            1 if rest.starts_with(b"ipc://localhost") || rest.starts_with(b"ipc.localhost") => {
                return true;
            }
            2 if rest.starts_with(b"tauri://")
                || rest.starts_with(b"tauri::ipc")
                || rest.starts_with(b"tauri_plugin_")
                || rest.starts_with(b"tauri_runtime")
                || (pos >= 1 && bytes[pos - 1] == b'@' && rest.starts_with(b"tauri-apps/")) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn scan_slash_tile<'a>(
    full_bytes: &'a [u8],
    mut pos: usize,
    tile_end: usize,
    seen_runs: &mut std::collections::HashSet<&'a [u8], FxBuildHasher>,
    recent_runs: &mut [&'a [u8]; 16],
    origins: &mut BTreeSet<String>,
    endpoints: &mut BTreeSet<String>,
    has_oauth2: &mut bool,
) -> usize {
    const MAX_SEEN_RUNS: usize = 65_536;
    while pos < tile_end {
        let Some(rel) = memchr::memchr(b'/', &full_bytes[pos..tile_end]) else {
            break;
        };
        let (start, end) = expand_printable_ascii_bounds(full_bytes, pos + rel);
        pos = end;

        let run_len = end - start;
        if run_len >= 4 {
            let slice = &full_bytes[start..end];
            let slot = (run_len
                .wrapping_mul(31)
                ^ usize::from(slice[0])
                ^ (usize::from(slice[run_len - 1]) << 2))
                & 15;
            if recent_runs[slot] == slice {
                continue;
            }
            if seen_runs.contains(slice) {
                recent_runs[slot] = slice;
                continue;
            }
            recent_runs[slot] = slice;
            if seen_runs.len() < MAX_SEEN_RUNS {
                seen_runs.insert(slice);
            }
            if !*has_oauth2 && run_len >= 12 && slice_contains_oauth_endpoint_ci(slice) {
                *has_oauth2 = true;
            }
            if let Ok(run) = std::str::from_utf8(slice) {
                scan_native_binary_ascii_run(run, origins, endpoints);
            }
        }
    }
    pos
}

/// Scans `full_bytes[region_start..region_end]` in 64 KiB L2-hot tiles so all SIMD passes
/// (`memchr(b'/')` + SWAR expansion, `memchr3(b'-', b'z', b'Z')` auth hints, fused
/// `memchr3(b'=', 0x0e, b'U')` for `basic realm=` / PyInstaller / `__TAURI_`, and single-pass
/// Teddy AC for `__cmd__` / `ipc` / `tauri`) hit L1/L2 cache instead of re-reading DRAM.
///
/// Printable ASCII runs and auth-hint boundary checks expand against `full_bytes`, so markers and
/// URLs spanning tile or parallel chunk boundaries are never split or missed.
#[allow(clippy::too_many_arguments)]
fn scan_native_region_tiled(
    full_bytes: &[u8],
    region_start: usize,
    region_end: usize,
    check_tauri: bool,
    pyinstaller_search_start: Option<usize>,
    origins: &mut BTreeSet<String>,
    endpoints: &mut BTreeSet<String>,
    flags: &mut NativeAuthFlags,
) -> (bool, bool) {
    const TILE_BYTES: usize = 64 * 1024;
    const TAURI_OVERLAP: usize = 24;

    let mut seen_runs: std::collections::HashSet<&[u8], FxBuildHasher> =
        std::collections::HashSet::with_hasher(FxBuildHasher::default());
    let mut recent_runs: [&[u8]; 16] = [&[]; 16];
    let mut has_tauri_marker = false;
    let mut has_pyinstaller = false;
    let mut slash_resume = region_start;
    let mut tile_start = region_start;

    while tile_start < region_end {
        let tile_end = tile_start.saturating_add(TILE_BYTES).min(region_end);

        // Pass 1 (warms L1/L2 with this 64 KiB tile): jump to `b'/'` via SIMD memchr, expand
        // enclosing printable ASCII bounds against `full_bytes` via 8-byte SWAR, and deduplicate.
        slash_resume = scan_slash_tile(
            full_bytes,
            slash_resume.max(tile_start),
            tile_end,
            &mut seen_runs,
            &mut recent_runs,
            origins,
            endpoints,
            &mut flags.has_oauth2,
        );

        // Pass 2 (L1/L2-hot): auth hints (`-`/`z`/`Z` and `Bearer `).
        if !flags.all_byte_hints_found() {
            scan_native_auth_hints_window(full_bytes, tile_start, tile_end, flags);
        }

        // Pass 3 (L1/L2-hot): fused 3-byte AVX2 `memchr3(b'=', 0x0e, b'U')` covering
        // `basic realm=` (`=`), PyInstaller magic cookie (`0x0e` at offset +7), and
        // `__TAURI__` / `__TAURI_INTERNALS__` (`U` at offset +4).
        let need_basic = !flags.has_basic;
        let need_tauri = check_tauri && !has_tauri_marker;
        let need_py = pyinstaller_search_start
            .is_some_and(|start| !has_pyinstaller && tile_end > start);
        if need_basic || need_tauri || need_py {
            let window = &full_bytes[tile_start..tile_end];
            for rel in memchr::memchr3_iter(b'=', 0x0e, b'U', window) {
                let idx = tile_start + rel;
                match full_bytes[idx] {
                    b'=' => {
                        if !flags.has_basic
                            && idx >= 11
                            && full_bytes[idx - 11..idx].eq_ignore_ascii_case(b"basic realm")
                        {
                            flags.has_basic = true;
                        }
                    }
                    0x0e => {
                        if let Some(py_start) = pyinstaller_search_start
                            && !has_pyinstaller
                            && idx >= 7
                            && idx - 7 >= py_start
                            && &full_bytes[idx - 7..=idx] == PYINSTALLER_MAGIC
                        {
                            has_pyinstaller = true;
                        }
                    }
                    _ => {
                        // b'U': byte 4 of `__TAURI__` or `__TAURI_INTERNALS__`.
                        if check_tauri && !has_tauri_marker && idx >= 4 {
                            let rest = &full_bytes[idx - 4..];
                            if rest.starts_with(b"__TAURI__")
                                || rest.starts_with(b"__TAURI_INTERNALS__")
                            {
                                has_tauri_marker = true;
                            }
                        }
                    }
                }
            }
        }

        // Pass 4 (L1/L2-hot): single-pass AVX2 Teddy AC for `__cmd__`, `ipc`, and `tauri`.
        if check_tauri && !has_tauri_marker {
            let win_start = tile_start.saturating_sub(TAURI_OVERLAP);
            if has_tauri_low_marker_bytes(&full_bytes[win_start..tile_end]) {
                has_tauri_marker = true;
            }
        }

        tile_start = tile_end;
    }

    (has_tauri_marker, has_pyinstaller)
}

/// Fused L2-tiled + multi-core parallel scanner for native binary bytes.
///
/// For buffers `>= 256 KiB` on multi-core hosts, partitions across `available_parallelism()`
/// threads via `std::thread::scope` (running chunk 0 on the caller thread to avoid an extra
/// spawn) and merges thread-local `BTreeSet`s and flags in deterministic chunk order.
fn scan_native_binary_fused(
    scan_slice: &[u8],
    check_tauri: bool,
    check_pyinstaller: bool,
    origins: &mut BTreeSet<String>,
    endpoints: &mut BTreeSet<String>,
    auth_hints: &mut BTreeSet<String>,
) -> (bool, bool) {
    const PARALLEL_THRESHOLD_BYTES: usize = 2 * 1024 * 1024;
    const MIN_CHUNK_BYTES: usize = 128 * 1024;
    const MAX_SEEN_RUNS: usize = 65_536;

    let pyinstaller_search_start = if check_pyinstaller && scan_slice.len() >= 32 {
        Some(scan_slice.len().saturating_sub(2 * 1024 * 1024))
    } else {
        None
    };

    let avail = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get);
    let num_threads = if scan_slice.len() >= PARALLEL_THRESHOLD_BYTES && avail >= 2 {
        avail.min(scan_slice.len() / MIN_CHUNK_BYTES).max(1)
    } else {
        1
    };

    let mut flags = NativeAuthFlags {
        has_oauth2: auth_hints.contains("oauth2"),
        ..NativeAuthFlags::default()
    };

    let (has_tauri_marker, has_pyinstaller) = if num_threads <= 1 {
        scan_native_region_tiled(
            scan_slice,
            0,
            scan_slice.len(),
            check_tauri,
            pyinstaller_search_start,
            origins,
            endpoints,
            &mut flags,
        )
    } else {
        let len = scan_slice.len();
        let chunk_size = len.div_ceil(num_threads);
        let init_oauth2 = flags.has_oauth2;
        let (mut has_tauri, mut has_py) = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(num_threads - 1);
            for t in 1..num_threads {
                let start = (t * chunk_size).min(len);
                let end = ((t + 1) * chunk_size).min(len);
                handles.push(scope.spawn(move || {
                    let mut local_origins = BTreeSet::new();
                    let mut local_endpoints = BTreeSet::new();
                    let mut local_flags = NativeAuthFlags {
                        has_oauth2: init_oauth2,
                        ..NativeAuthFlags::default()
                    };
                    let (tauri_hit, py_hit) = scan_native_region_tiled(
                        scan_slice,
                        start,
                        end,
                        check_tauri,
                        pyinstaller_search_start,
                        &mut local_origins,
                        &mut local_endpoints,
                        &mut local_flags,
                    );
                    NativeRegionScanResult {
                        origins: local_origins,
                        endpoints: local_endpoints,
                        auth_flags: local_flags,
                        has_tauri_marker: tauri_hit,
                        has_pyinstaller: py_hit,
                    }
                }));
            }

            // Execute chunk 0 on the caller thread while worker threads scan chunks 1..num_threads.
            let chunk0_end = chunk_size.min(len);
            let (mut tauri_acc, mut py_acc) = scan_native_region_tiled(
                scan_slice,
                0,
                chunk0_end,
                check_tauri,
                pyinstaller_search_start,
                origins,
                endpoints,
                &mut flags,
            );

            // Merge worker results in deterministic chunk order (1..num_threads).
            for handle in handles {
                if let Ok(res) = handle.join() {
                    origins.extend(res.origins);
                    endpoints.extend(res.endpoints);
                    flags.merge(&res.auth_flags);
                    tauri_acc |= res.has_tauri_marker;
                    py_acc |= res.has_pyinstaller;
                }
            }
            (tauri_acc, py_acc)
        });
        has_tauri &= check_tauri;
        has_py &= check_pyinstaller;
        (has_tauri, has_py)
    };

    flags.insert_into(auth_hints);

    let need_per_run_auth =
        (!flags.has_bearer && flags.has_auth_word) || (!flags.has_oauth2 && flags.has_auth_code);
    if need_per_run_auth {
        let len = scan_slice.len();
        let mut seen_auth: std::collections::HashSet<&[u8], FxBuildHasher> =
            std::collections::HashSet::with_hasher(FxBuildHasher::default());
        let mut pos = 0usize;
        while pos < len && auth_hints.len() < 8 {
            let Some(rel) = memchr::memchr2(b'z', b'Z', &scan_slice[pos..]) else {
                break;
            };
            let (start, end) = expand_printable_ascii_bounds(scan_slice, pos + rel);
            pos = end;

            if end - start >= 7 {
                let slice = &scan_slice[start..end];
                if seen_auth.contains(slice) {
                    continue;
                }
                if seen_auth.len() < MAX_SEEN_RUNS {
                    seen_auth.insert(slice);
                }
                if let Ok(run) = std::str::from_utf8(slice) {
                    scan_native_auth_hints(run, auth_hints);
                }
            }
        }
    }

    (has_tauri_marker, has_pyinstaller)
}

fn scan_printable_ascii_bytes(
    scan_slice: &[u8],
    origins: &mut BTreeSet<String>,
    endpoints: &mut BTreeSet<String>,
    auth_hints: &mut BTreeSet<String>,
) {
    let _ = scan_native_binary_fused(scan_slice, false, false, origins, endpoints, auth_hints);
}

/// Scans a PyInstaller CArchive embedded at the tail of a PE or ELF binary when the
/// `MEI\x0c\x0b\x0a\x0b\x0e` magic cookie is present.
fn scan_pyinstaller_carchive(
    bytes: &[u8],
    origins: &mut BTreeSet<String>,
    endpoints: &mut BTreeSet<String>,
    auth_hints: &mut BTreeSet<String>,
) {
    if bytes.len() < 32 {
        return;
    }
    // Search within the last 2 MiB of the binary (covers Authenticode trailers on Windows PE)
    // using SIMD reverse substring search for `MEI\x0c\x0b\x0a\x0b\x0e`.
    let search_start = bytes.len().saturating_sub(2 * 1024 * 1024);
    let tail = &bytes[search_start..];
    let Some(rel_cookie) = memchr::memmem::rfind(tail, PYINSTALLER_MAGIC) else {
        return;
    };
    let cookie_pos = search_start + rel_cookie;

    // PyInstaller cookies are 88 bytes (v2.1+ with 64-byte pylibname) or 24 bytes (v2.0).
    for cookie_size in [88usize, 24usize] {
        let Some(pkg_end) = cookie_pos.checked_add(cookie_size) else {
            continue;
        };
        if pkg_end > bytes.len() {
            continue;
        }
        let Some(pkg_len) = read_u32_be(bytes, cookie_pos + 8).and_then(|v| usize::try_from(v).ok())
        else {
            continue;
        };
        let Some(toc_off) =
            read_u32_be(bytes, cookie_pos + 12).and_then(|v| usize::try_from(v).ok())
        else {
            continue;
        };
        let Some(toc_len) =
            read_u32_be(bytes, cookie_pos + 16).and_then(|v| usize::try_from(v).ok())
        else {
            continue;
        };
        if pkg_len < cookie_size || toc_len < 18 {
            continue;
        }
        let Some(pkg_start) = pkg_end.checked_sub(pkg_len) else {
            continue;
        };
        let Some(toc_start) = pkg_start.checked_add(toc_off) else {
            continue;
        };
        let Some(toc_end) = toc_start.checked_add(toc_len) else {
            continue;
        };
        if toc_end > cookie_pos {
            continue;
        }

        let mut cursor = toc_start;
        let mut total_decompressed = 0usize;
        let mut parsed_entries = 0usize;
        while cursor + 18 <= toc_end {
            let Some(entry_len) =
                read_u32_be(bytes, cursor).and_then(|v| usize::try_from(v).ok())
            else {
                break;
            };
            if entry_len < 18 || cursor.checked_add(entry_len).is_none_or(|e| e > toc_end) {
                break;
            }
            let Some(entry_pos) =
                read_u32_be(bytes, cursor + 4).and_then(|v| usize::try_from(v).ok())
            else {
                break;
            };
            let Some(cmprsd_sz) =
                read_u32_be(bytes, cursor + 8).and_then(|v| usize::try_from(v).ok())
            else {
                break;
            };
            let Some(uncmprsd_sz) =
                read_u32_be(bytes, cursor + 12).and_then(|v| usize::try_from(v).ok())
            else {
                break;
            };
            let cmprs_flag = bytes[cursor + 16];
            parsed_entries += 1;

            if let Some(data_start) = pkg_start.checked_add(entry_pos)
                && let Some(data_end) = data_start.checked_add(cmprsd_sz)
                && data_end <= cookie_pos
                && uncmprsd_sz <= 8 * 1024 * 1024
                && total_decompressed < MAX_PYINSTALLER_DECOMPRESSED_BYTES
            {
                let raw = &bytes[data_start..data_end];
                if cmprs_flag == 1 {
                    let remaining = MAX_PYINSTALLER_DECOMPRESSED_BYTES - total_decompressed;
                    let cap = remaining.min(8 * 1024 * 1024);
                    let mut decoder = ZlibDecoder::new(raw);
                    let mut out = Vec::new();
                    let limit = (cap as u64).saturating_add(1);
                    if decoder.by_ref().take(limit).read_to_end(&mut out).is_ok()
                        && out.len() <= cap
                    {
                        total_decompressed += out.len();
                        scan_printable_ascii_bytes(&out, origins, endpoints, auth_hints);
                    }
                } else if cmprs_flag == 0 && raw.len() <= 8 * 1024 * 1024 {
                    total_decompressed = total_decompressed.saturating_add(raw.len());
                    scan_printable_ascii_bytes(raw, origins, endpoints, auth_hints);
                }
            }

            cursor += entry_len;
        }

        if parsed_entries > 0 {
            break;
        }
    }
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Filters source-specific false-positive routes such as Sigstore Rekor's `/api/v1/log/entries`
/// embedded in Go/Cosign binaries that are not Rekor itself.
fn filter_source_specific_noise(source_name: &str, endpoints: &mut BTreeSet<String>) {
    let is_rekor = source_name.to_ascii_lowercase().contains("rekor");
    if !is_rekor {
        endpoints.retain(|ep| {
            ep != "/api/v1/log/entries" && !ep.starts_with("/api/v1/log/entries/")
        });
    }
}

#[inline]
fn is_auth_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Scans `bytes[win_start..win_end]` with SIMD `memchr3(b'-', b'z', b'Z')`, `Bearer `, and
/// `basic realm=` for native auth hints, verifying all surrounding context and word boundaries
/// against `bytes` so patterns crossing tile or chunk boundaries are never missed or misclassified.
#[inline(never)]
fn scan_native_auth_hints_window(
    bytes: &[u8],
    win_start: usize,
    win_end: usize,
    flags: &mut NativeAuthFlags,
) {
    let len = bytes.len();
    let window = &bytes[win_start..win_end];
    let mut has_gotify = flags.has_gotify;
    let mut has_syncthing = flags.has_syncthing;
    let mut has_x_api_key = flags.has_x_api_key;
    let mut has_auth_token = flags.has_auth_token;
    let mut has_api_key = flags.has_api_key;
    let mut has_bearer = flags.has_bearer;
    let mut has_auth_word = flags.has_auth_word;
    let mut has_basic = flags.has_basic;
    let mut has_auth_code = flags.has_auth_code;

    for rel in memchr::memchr3_iter(b'-', b'z', b'Z', window) {
        let idx = win_start + rel;
        if bytes[idx] == b'-' {
            if idx == 0 || idx + 1 >= len {
                continue;
            }
            let prev = bytes[idx - 1] | 0x20;
            let next = bytes[idx + 1] | 0x20;
            if prev == b'i' && next == b'k' {
                if ((!has_x_api_key || !has_api_key)
                    || (!has_syncthing && idx >= 15 && bytes[idx - 4] == b'-'))
                    && idx >= 3
                    && idx + 4 <= len
                    && (bytes[idx - 2] | 0x20) == b'p'
                    && (bytes[idx - 3] | 0x20) == b'a'
                    && (bytes[idx + 2] | 0x20) == b'e'
                    && (bytes[idx + 3] | 0x20) == b'y'
                {
                    let start = idx - 3;
                    let end = idx + 4;
                    if !has_syncthing
                        && start >= 12
                        && bytes[start - 1] == b'-'
                        && bytes[start - 12..start].eq_ignore_ascii_case(b"x-syncthing-")
                    {
                        has_syncthing = true;
                    }
                    if !has_x_api_key
                        && start >= 2
                        && bytes[start - 1] == b'-'
                        && (bytes[start - 2] | 0x20) == b'x'
                    {
                        has_x_api_key = true;
                    }
                    if !has_api_key
                        && (start == 0 || !is_auth_ident_byte(bytes[start - 1]))
                        && (end == len || !is_auth_ident_byte(bytes[end]))
                    {
                        has_api_key = true;
                    }
                }
            } else if prev == b'x' {
                let tail = &bytes[idx + 1..];
                if !has_gotify
                    && next == b'g'
                    && tail.len() >= 10
                    && tail[..10].eq_ignore_ascii_case(b"gotify-key")
                {
                    has_gotify = true;
                } else if !has_auth_token
                    && next == b'a'
                    && tail.len() >= 10
                    && (tail[1] | 0x20) == b'u'
                    && tail[..10].eq_ignore_ascii_case(b"auth-token")
                {
                    has_auth_token = true;
                }
            } else if !has_basic
                && prev == b'w'
                && next == b'a'
                && idx >= 3
                && idx + 20 <= len
                && bytes[idx - 3..idx].eq_ignore_ascii_case(b"www")
                && bytes[idx + 1..idx + 20].eq_ignore_ascii_case(b"authenticate: basic")
            {
                has_basic = true;
            }
        } else if (!has_auth_word || !has_bearer || !has_basic || !has_auth_code)
            && idx >= 7
            && idx + 6 <= len
            && (bytes[idx - 1] | 0x20) == b'i'
            && (bytes[idx + 1] | 0x20) == b'a'
        {
            let tail = &bytes[idx + 6..];
            // When `has_auth_word` is already set, only verify `authorization` if the following
            // byte can start `: bearer`, `: basic`, or `_code` (skipping repeated `: bearer` too).
            let need_tail = if has_auth_word {
                match tail.first().copied() {
                    Some(b':') => {
                        (!has_bearer && tail.len() >= 8 && (tail[3] | 0x20) == b'e')
                            || (!has_basic && tail.len() >= 7 && (tail[3] | 0x20) == b'a')
                    }
                    Some(b'_') => !has_auth_code && tail.len() >= 5,
                    _ => false,
                }
            } else {
                true
            };
            if need_tail
                && bytes[idx - 7..idx].eq_ignore_ascii_case(b"authori")
                && bytes[idx + 1..idx + 6].eq_ignore_ascii_case(b"ation")
            {
                has_auth_word = true;
                if !has_bearer && tail.len() >= 8 && tail[..8].eq_ignore_ascii_case(b": bearer") {
                    has_bearer = true;
                } else if !has_basic && tail.len() >= 7 && tail[..7].eq_ignore_ascii_case(b": basic")
                {
                    has_basic = true;
                } else if !has_auth_code
                    && tail.len() >= 5
                    && tail[..5].eq_ignore_ascii_case(b"_code")
                {
                    has_auth_code = true;
                }
            }
        }
    }

    if !has_bearer {
        let b_start = win_start.saturating_sub(6);
        if F_BEARER_SPACE.find(&bytes[b_start..win_end]).is_some() {
            has_bearer = true;
        }
    }

    flags.has_gotify = has_gotify;
    flags.has_syncthing = has_syncthing;
    flags.has_x_api_key = has_x_api_key;
    flags.has_auth_token = has_auth_token;
    flags.has_api_key = has_api_key;
    flags.has_bearer = has_bearer;
    flags.has_auth_word = has_auth_word;
    flags.has_basic = has_basic;
    flags.has_auth_code = has_auth_code;
}

/// Single-pass `RegexSet` (Aho–Corasick literal prefilter + multi-pattern DFA:
/// <https://en.wikipedia.org/wiki/Aho%E2%80%93Corasick_algorithm>) for native binary auth hints.
static NATIVE_AUTH_SET: std::sync::LazyLock<Option<regex::RegexSet>> =
    std::sync::LazyLock::new(|| {
        regex::RegexSet::new([
            r"(?i)x-gotify-key",                                   // 0
            r"(?i)x-syncthing-api-key",                            // 1
            r"(?i)x-api-key",                                      // 2
            r"(?i)x-auth-token",                                   // 3
            r"(?i)(?:^|[^a-z0-9_-])api-key(?:$|[^a-z0-9_-])",      // 4
            r"(?i)authorization: bearer",                          // 5
            r"Bearer ",                                            // 6
            r"(?i)authorization",                                  // 7
            r"(?i)bearer",                                         // 8
            r"(?i)(?:authorization: basic|www-authenticate: basic|basic realm=)", // 9
            r"(?i)/oauth2?/(?:authorize|token)",                   // 10
            r"(?i)oauth2",                                         // 11
            r"(?i)authorization_code",                             // 12
        ])
        .ok()
    });

/// Scans an ASCII run for deterministic authentication header / scheme hints.
fn scan_native_auth_hints(run: &str, auth_hints: &mut BTreeSet<String>) {
    if auth_hints.len() >= 8 || run.len() < 7 {
        return;
    }
    let Some(set) = NATIVE_AUTH_SET.as_ref() else {
        return;
    };
    let m = set.matches(run);
    if !m.matched_any() {
        return;
    }
    if m.matched(0) {
        auth_hints.insert("header:X-Gotify-Key".to_string());
    }
    if m.matched(1) {
        auth_hints.insert("header:X-Syncthing-API-Key".to_string());
    }
    if m.matched(2) {
        auth_hints.insert("header:X-API-Key".to_string());
    }
    if m.matched(3) {
        auth_hints.insert("header:X-Auth-Token".to_string());
    }
    if m.matched(4) {
        auth_hints.insert("header:api-key".to_string());
    }
    if m.matched(5) || m.matched(6) || (m.matched(7) && m.matched(8)) {
        auth_hints.insert("bearer".to_string());
    }
    if m.matched(9) {
        auth_hints.insert("basic".to_string());
    }
    if m.matched(10) || (m.matched(11) && m.matched(12)) {
        auth_hints.insert("oauth2".to_string());
    }
}

fn env_var_prefix_from_name(name: &str) -> String {
    let stem = name
        .rsplit('/')
        .next()
        .unwrap_or(name)
        .trim_end_matches(".exe")
        .trim_end_matches(".zip")
        .trim_end_matches(".tar.gz")
        .trim_end_matches(".tgz")
        .trim_end_matches(".jar")
        .trim_end_matches(".war")
        .trim_end_matches("-cli");
    let mut out = String::new();
    let mut prev_us = false;
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "APP".to_string()
    } else {
        trimmed
    }
}

fn infer_native_auth_flow(
    name: &str,
    base_url: &str,
    auth_hints: &BTreeSet<String>,
    endpoints: &[String],
    origins: &[String],
) -> AuthFlow {
    let env_prefix = env_var_prefix_from_name(name);

    // 1. Specific API-key headers (most specific first)
    for (hint, header_name) in [
        ("header:X-Gotify-Key", "X-Gotify-Key"),
        ("header:X-Syncthing-API-Key", "X-Syncthing-API-Key"),
        ("header:X-API-Key", "X-API-Key"),
        ("header:X-Auth-Token", "X-Auth-Token"),
        ("header:api-key", "api-key"),
    ] {
        if auth_hints.contains(hint) {
            return AuthFlow::ApiKey {
                placement: ParamLocation::Header,
                name: header_name.to_string(),
                env_var: format!("{env_prefix}_API_KEY"),
            };
        }
    }

    // 2. Bearer token (`Authorization: Bearer`)
    let signin_route = endpoints.iter().find(|ep| {
        let lower = ep.to_ascii_lowercase();
        lower.ends_with("/auth/signin")
            || lower.ends_with("/auth/login")
            || lower == "/api/signin"
            || lower == "/api/login"
            || lower.ends_with("/auth-with-password")
            || lower.ends_with("/auth-refresh")
    });
    if auth_hints.contains("bearer") {
        return AuthFlow::BearerToken {
            env_var: format!("{env_prefix}_TOKEN"),
            refresh_url: signin_route.map(|r| format!("{}{r}", base_url.trim_end_matches('/'))),
        };
    }

    // 3. OAuth2 endpoints or hints
    let oauth_auth = endpoints
        .iter()
        .find(|ep| {
            let l = ep.to_ascii_lowercase();
            l.ends_with("/oauth/authorize") || l.ends_with("/oauth2/authorize")
        })
        .cloned();
    let oauth_tok = endpoints
        .iter()
        .find(|ep| {
            let l = ep.to_ascii_lowercase();
            l.ends_with("/oauth/token") || l.ends_with("/oauth2/token")
        })
        .cloned();
    if auth_hints.contains("oauth2") || (oauth_auth.is_some() && oauth_tok.is_some()) {
        let base = origins
            .first()
            .map_or(base_url, String::as_str)
            .trim_end_matches('/');
        let authorize_url = oauth_auth
            .map_or_else(|| format!("{base}/oauth/authorize"), |p| format!("{base}{p}"));
        let token_url = oauth_tok
            .map_or_else(|| format!("{base}/oauth/token"), |p| format!("{base}{p}"));
        return AuthFlow::OAuth2Pkce {
            authorize_url,
            token_url,
            scopes: Vec::new(),
        };
    }

    // 4. Sign-in / login API route (`/api/auth/signin`, `/api/auth/login`, etc.)
    if let Some(route) = signin_route {
        return AuthFlow::BearerToken {
            env_var: format!("{env_prefix}_TOKEN"),
            refresh_url: Some(format!("{}{route}", base_url.trim_end_matches('/'))),
        };
    }

    // 5. HTTP Basic auth
    if auth_hints.contains("basic") {
        return AuthFlow::BasicAuth {
            env_var: format!("{env_prefix}_BASIC_AUTH"),
        };
    }

    AuthFlow::None
}

fn rebind_auth_flow_env_var(auth: &AuthFlow, cli_name: &str) -> AuthFlow {
    let prefix = env_var_prefix_from_name(cli_name);
    match auth {
        AuthFlow::ApiKey {
            placement, name, ..
        } => AuthFlow::ApiKey {
            placement: *placement,
            name: name.clone(),
            env_var: format!("{prefix}_API_KEY"),
        },
        AuthFlow::BearerToken { refresh_url, .. } => AuthFlow::BearerToken {
            env_var: format!("{prefix}_TOKEN"),
            refresh_url: refresh_url.clone(),
        },
        AuthFlow::BasicAuth { .. } => AuthFlow::BasicAuth {
            env_var: format!("{prefix}_BASIC_AUTH"),
        },
        other => other.clone(),
    }
}

/// Deterministically infers the HTTP method, `Effects`, and `destructive` flag for a native
/// binary route based on its static path segments.
fn infer_native_http_method(path_template: &str) -> (&'static str, Effects, bool) {
    let static_segs: Vec<String> = path_template
        .split('/')
        .filter(|s| !s.is_empty() && !s.starts_with('{'))
        .map(str::to_ascii_lowercase)
        .collect();
    let Some(last) = static_segs.last().map(String::as_str) else {
        return ("GET", Effects::ReadOnly, false);
    };

    // DELETE verbs
    if matches!(
        last,
        "delete"
            | "remove"
            | "destroy"
            | "purge"
            | "drop"
            | "prune"
            | "clear"
            | "unsubscribe"
            | "unregister"
            | "uninstall"
    ) || last.starts_with("delete-")
        || last.starts_with("remove-")
    {
        return ("DELETE", Effects::Idempotent, true);
    }

    // PUT verbs
    if matches!(last, "put" | "replace" | "overwrite" | "set" | "upsert")
        || last.starts_with("replace-")
        || last.starts_with("set-")
    {
        return ("PUT", Effects::Idempotent, false);
    }

    // PATCH verbs
    if matches!(last, "patch" | "update" | "edit" | "modify" | "rename")
        || last.starts_with("patch-")
        || last.starts_with("update-")
    {
        return ("PATCH", Effects::Idempotent, false);
    }

    // Destructive POST verbs
    if matches!(
        last,
        "revoke" | "disable" | "deactivate" | "shutdown" | "reset" | "stop" | "kill" | "abort"
    ) {
        return ("POST", Effects::NonIdempotent, true);
    }

    // Standard POST verbs / actions
    if matches!(
        last,
        "signin"
            | "sign-in"
            | "login"
            | "log-in"
            | "logout"
            | "log-out"
            | "signup"
            | "sign-up"
            | "register"
            | "auth-with-password"
            | "auth-refresh"
            | "refresh"
            | "token"
            | "enable"
            | "activate"
            | "elevate"
            | "batch"
            | "bulk"
            | "upload"
            | "import"
            | "export"
            | "create"
            | "new"
            | "add"
            | "insert"
            | "submit"
            | "send"
            | "publish"
            | "trigger"
            | "run"
            | "exec"
            | "execute"
            | "start"
            | "restart"
            | "reload"
            | "sync"
            | "scan"
            | "backup"
            | "restore"
            | "verify"
            | "validate"
            | "test"
            | "search"
            | "facet-search"
            | "multi-search"
            | "query"
            | "embed"
            | "rerank"
            | "fetch"
            | "apply"
            | "cancel"
            | "pause"
            | "resume"
            | "close"
            | "open"
            | "lock"
            | "unlock"
            | "approve"
            | "reject"
            | "invite"
            | "join"
            | "leave"
            | "clone"
            | "copy"
            | "move"
            | "merge"
            | "commit"
            | "rollback"
            | "flush"
            | "compact"
            | "reindex"
            | "migrate"
            | "notify"
            | "message"
    ) || last.starts_with("create-")
        || last.starts_with("upload-")
        || last.starts_with("batch-")
    {
        return ("POST", Effects::NonIdempotent, false);
    }

    // Check penultimate segment when last segment is a sub-target (e.g. `/api/settings/test/s3`)
    if static_segs.len() >= 2 {
        let prev = static_segs[static_segs.len() - 2].as_str();
        if matches!(prev, "test" | "upload" | "create" | "batch" | "import") {
            return ("POST", Effects::NonIdempotent, false);
        }
        if matches!(prev, "delete" | "remove") {
            return ("DELETE", Effects::Idempotent, true);
        }
    }

    ("GET", Effects::ReadOnly, false)
}

/// Synthesizes a deterministic 100/100 `clispec` v0.3 [`TargetSpec`] (`TargetKind::Desktop`) and
/// [`EvidenceLedger`] from a native ELF, PE, or Mach-O binary under `AuthorizedDeep` policy.
pub fn synthesize_from_native_binary_bytes(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let report = inspect_native_binary_bytes(source_name, bytes, policy)?;
    synthesize_from_native_report(cli_name, source_name, &report, policy)
}

fn synthesize_from_native_report(
    cli_name: &str,
    source_name: &str,
    report: &NativeBinaryReport,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();
    let mut seen_commands = reserved_cli_commands();

    for route in &report.endpoints {
        push_native_binary_http_endpoint(
            &mut ledger,
            &mut endpoints,
            &mut seen_commands,
            source_name,
            &report.format,
            route,
        );
    }

    for cmd in &report.tauri_commands {
        push_tauri_ipc_endpoint(
            &mut ledger,
            &mut endpoints,
            &mut seen_commands,
            source_name,
            cmd,
        );
    }

    for ch in &report.ipc_channels {
        push_electron_ipc_endpoint(
            &mut ledger,
            &mut endpoints,
            &mut seen_commands,
            source_name,
            ch,
        );
    }

    if endpoints.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "no REST/HTTP API endpoints or desktop IPC commands discovered in {} artifact '{source_name}'",
                report.format
            ),
        )
        .with_hint(
            "Verify the artifact embeds HTTP/REST routes (/api/..., /rest/..., /v1/...), Tauri commands, or Electron IPC channels, or supply a HAR/OpenAPI spec",
        ));
    }

    endpoints.sort_by(|a, b| a.command_path.cmp(&b.command_path));

    let base_url = if report.origins.is_empty() && report.endpoints.is_empty() {
        if !report.tauri_commands.is_empty() {
            format!("tauri-ipc://{cli_name}")
        } else if !report.ipc_channels.is_empty() {
            format!("electron-ipc://{cli_name}")
        } else {
            select_native_base_url(cli_name, source_name, &report.origins)
        }
    } else {
        select_native_base_url(cli_name, source_name, &report.origins)
    };
    let extra_origins = report
        .origins
        .iter()
        .filter(|o| o.as_str() != base_url.as_str())
        .cloned()
        .collect();
    let auth = rebind_auth_flow_env_var(&report.auth_detected, cli_name);

    let unknowns = vec![ResidualUnknown {
        id: "unk_native_binary_runtime".to_string(),
        kind: "runtime_wire_capture".to_string(),
        question: format!(
            "Static {} inspection discovered candidate routes/IPC commands without recorded live wire schemas.",
            report.format.to_uppercase()
        ),
        suggested_action:
            "Record an authorized HAR 1.2 capture or probe a local instance to verify HTTP methods, auth headers, IPC payloads, and response schemas."
                .to_string(),
        resolved: false,
    }];

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!(
                "Desktop CLI synthesized from {} artifact '{source_name}'",
                report.format.to_uppercase()
            ),
            kind: TargetKind::Desktop,
            policy,
            base_url,
            extra_origins,
            auth,
            auth_alternatives: Vec::new(),
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
}

fn select_native_base_url(cli_name: &str, source_name: &str, origins: &[String]) -> String {
    let cli_stem = cli_name
        .trim_end_matches("-cli")
        .to_ascii_lowercase();
    let src_stem = source_name
        .rsplit('/')
        .next()
        .unwrap_or(source_name)
        .split(['.', '-', '_'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    let is_deprioritized_port = |port: u16| -> bool {
        if port == 11434 && (cli_stem == "ollama" || src_stem == "ollama") {
            return false;
        }
        if port == 4646 && (cli_stem == "nomad" || src_stem == "nomad") {
            return false;
        }
        DEPRIORITIZED_LOCALHOST_PORTS.contains(&port)
    };

    // 1. Prefer explicit loopback server origins with a non-deprioritized port (e.g.
    // `http://localhost:7700`, `http://127.0.0.1:8384`), ordered by numeric port ascending.
    // Deprioritize Vite dev (`:1420`), OTLP (`:4317`), Nomad (`:4646`), and Ollama (`:11434`).
    let mut preferred_loopback: Vec<(u16, &str)> = Vec::new();
    let mut deprioritized_loopback: Vec<(u16, &str)> = Vec::new();
    let mut non_loopback: Vec<&str> = Vec::new();

    for origin in origins {
        if let Ok(u) = url::Url::parse(origin)
            && matches!(u.host_str(), Some("127.0.0.1" | "localhost"))
            && let Some(port) = u.port()
        {
            if is_deprioritized_port(port) {
                deprioritized_loopback.push((port, origin.as_str()));
            } else {
                preferred_loopback.push((port, origin.as_str()));
            }
        } else {
            non_loopback.push(origin.as_str());
        }
    }

    preferred_loopback.sort_by_key(|(port, origin)| (*port, *origin));
    if let Some((_, best)) = preferred_loopback.first() {
        return (*best).to_string();
    }

    // 2. Next, prefer an origin whose host mentions the CLI or binary stem (e.g. `caddyserver.com`).
    for stem in [cli_stem.as_str(), src_stem.as_str()] {
        if stem.len() >= 4
            && let Some(found) = non_loopback.iter().find(|o| {
                url::Url::parse(o)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                    .is_some_and(|h| h.contains(stem))
            })
        {
            return (*found).to_string();
        }
    }

    // 3. Prefer any clean non-loopback origin (excluding third-party SDK/doc hosts) over
    // deprioritized hosts and auxiliary localhost ports.
    if let Some(first_public) = non_loopback.iter().find(|o| {
        url::Url::parse(o)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .is_none_or(|h| !is_deprioritized_native_host(&h))
    }) {
        return (*first_public).to_string();
    }
    if let Some(first_public) = non_loopback.first() {
        return (*first_public).to_string();
    }

    // 4. Only fall back to deprioritized localhost ports if no better candidate exists.
    deprioritized_loopback.sort_by_key(|(port, origin)| (*port, *origin));
    if let Some((_, fallback)) = deprioritized_loopback.first() {
        return (*fallback).to_string();
    }

    // 5. Default local server origin.
    "http://127.0.0.1:8080".to_string()
}

fn push_native_binary_http_endpoint(
    ledger: &mut EvidenceLedger,
    endpoints: &mut Vec<EndpointSpec>,
    seen_commands: &mut BTreeSet<String>,
    source_name: &str,
    format: &str,
    path_template: &str,
) {
    let mut params = Vec::new();
    let mut seen_flags = reserved_global_flags();
    let mut static_segs = Vec::new();

    for seg in path_template.split('/').filter(|s| !s.is_empty()) {
        if let Some(param_raw) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let cli_flag = unique_param_flag(param_raw, &mut seen_flags);
            params.push(ParamSpec {
                default: None,
                name: param_raw.to_string(),
                cli_flag,
                location: ParamLocation::Path,
                param_type: "string".to_string(),
                required: true,
                description: Some(format!("Path parameter '{param_raw}' for '{path_template}'")),
            });
        } else {
            static_segs.push(seg);
        }
    }

    // Skip leading generic API prefix (`api`, `rest`, `v1`, `v2`, `v3`) when choosing group/action
    // so commands read naturally (e.g. `/rest/system/status` -> `system status`,
    // `/api/collections/{collection}/records` -> `collections records`).
    let meaningful: &[&str] = match static_segs.first().copied() {
        Some("api" | "rest") if static_segs.len() >= 2 => {
            let rest = &static_segs[1..];
            match rest.first().copied() {
                Some("v1" | "v2" | "v3") if rest.len() >= 2 => &rest[1..],
                _ => rest,
            }
        }
        Some("v1" | "v2" | "v3") if static_segs.len() >= 2 => &static_segs[1..],
        _ => &static_segs,
    };

    let raw_group = meaningful.first().copied().unwrap_or("api");
    let raw_action = if meaningful.len() >= 2 {
        meaningful[1..].join("-")
    } else {
        "get".to_string()
    };

    let mut group = sanitize_desktop_token(raw_group);
    if is_reserved_top_level(&group) {
        group = format!("api-{group}");
    }
    let action = sanitize_desktop_token(&raw_action);
    let command_path = unique_desktop_command_path(&group, &action, seen_commands);
    let (method, effects, destructive) = infer_native_http_method(path_template);

    let rec = EvidenceRecord::new(
        SourceKind::DesktopIpc,
        format!("{source_name}#{format}:{path_template}"),
        format!("Native {format} binary route '{method} {path_template}' -> {command_path}"),
        Confidence::Medium,
        serde_json::json!({
            "transport": "http",
            "binary_format": format,
            "method": method,
            "path_template": path_template,
            "command_path": command_path,
        }),
    );
    let ev_id = ledger.insert(rec);

    endpoints.push(EndpointSpec {
        command_path,
        description: format!("Call native {format} HTTP route '{method} {path_template}'"),
        method: method.to_string(),
        path_template: path_template.to_string(),
        effects,
        output_kind: OutputKind::Data,
        cardinality: Some(Cardinality::Single),
        pagination: None,
        destructive,
        idempotency_header: None,
        static_headers: Vec::new(),
        params,
        output_fields: vec![OutputField {
            name: "result".to_string(),
            field_type: FieldType::String,
            nullable: true,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        }],
        media_type: None,
        evidence_ids: vec![ev_id],
    });
}

/// Standard Go/Rust HTTP monitoring, health, and metrics routes (e.g. NATS, Kubernetes, Prometheus).
const NATIVE_MONITORING_ROUTES: &[&str] = &[
    "/healthz",
    "/readyz",
    "/livez",
    "/varz",
    "/connz",
    "/routez",
    "/gatewayz",
    "/leafz",
    "/subsz",
    "/jsz",
    "/accountz",
    "/metrics",
];

fn contains_native_monitoring_route(run: &str) -> bool {
    run.contains('/') && NATIVE_MONITORING_ROUTES.iter().any(|r| run.contains(r))
}

fn scan_native_monitoring_routes(run: &str, endpoints: &mut BTreeSet<String>) {
    let bytes = run.as_bytes();
    const FS_PREFIXES: &[&str] = &[
        "src", "pkg", "lib", "internal", "vendor", "cmd", "usr", "var", "etc", "opt", "test",
        "tests", "docs",
    ];

    for &route in NATIVE_MONITORING_ROUTES {
        let mut search_pos = 0usize;
        while let Some(rel) = run[search_pos..].find(route) {
            let match_start = search_pos + rel;
            let match_end = match_start + route.len();
            search_pos = match_start + 1;

            // Check following character boundary: reject longer identifier/file tokens like
            // `/jszip`, `/metrics.go`, `/metrics_test`, `/healthz-v2`.
            if let Some(&next) = bytes.get(match_end)
                && (next.is_ascii_lowercase()
                    || next.is_ascii_digit()
                    || matches!(next, b'_' | b'-' | b'.'))
            {
                continue;
            }

            // Reject filesystem/source-tree paths like `pkg/metrics/counter.go` or `src/healthz`.
            let prev_slice = &run[..match_start];
            let preceded_by_fs = FS_PREFIXES.iter().any(|p| {
                prev_slice.ends_with(p)
                    && prev_slice
                        .len()
                        .checked_sub(p.len())
                        .is_none_or(|idx| {
                            idx == 0 || !prev_slice.as_bytes()[idx - 1].is_ascii_alphanumeric()
                        })
            });
            if preceded_by_fs {
                continue;
            }

            endpoints.insert(route.to_string());
            break;
        }
    }
}

fn scan_native_binary_ascii_run(
    run: &str,
    origins: &mut BTreeSet<String>,
    endpoints: &mut BTreeSet<String>,
) {
    let has_monitoring = contains_native_monitoring_route(run);
    // Fast pre-check: skip ASCII runs that contain no URL scheme, API prefix, templated route,
    // or standard monitoring route.
    if !has_monitoring
        && !run.contains("http://")
        && !run.contains("https://")
        && !run.contains("/api/")
        && !run.contains("/rest/")
        && !run.contains("/v1/")
        && !run.contains("/v2/")
        && !run.contains("/v3/")
        && !run.contains("/{")
    {
        return;
    }

    // 1. Extract HTTP/HTTPS URLs, splitting before any concatenated `http://` or `https://`
    // (common in Go/Rust packed `.rodata` string tables).
    let mut search_pos = 0usize;
    while search_pos < run.len() {
        let rest = &run[search_pos..];
        let next_http = rest.find("http://");
        let next_https = rest.find("https://");
        let rel = match (next_http, next_https) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => break,
        };
        let url_start = search_pos + rel;
        let scheme_len = if run[url_start..].starts_with("https://") {
            8
        } else {
            7
        };
        let after_scheme = &run[url_start + scheme_len..];

        // Bound candidate at whitespace, delimiters, or next concatenated scheme.
        let mut end_rel = after_scheme
            .find(|c: char| {
                !(c.is_ascii_alphanumeric()
                    || matches!(c, '.' | '_' | '-' | ':' | '/' | '{' | '}' | '%'))
            })
            .unwrap_or(after_scheme.len());
        if let Some(next_s) = after_scheme[..end_rel]
            .find("http://")
            .or_else(|| after_scheme[..end_rel].find("https://"))
        {
            end_rel = end_rel.min(next_s);
        }

        let candidate = &run[url_start..url_start + scheme_len + end_rel];
        extract_native_url_candidate(candidate, origins, endpoints);

        search_pos = url_start + scheme_len;
    }

    // 2. Extract relative REST routes (`/api/...`, `/rest/...`, `/v1/...`, `/v2/...`, `/v3/...`),
    // splitting before any concatenated route prefix or URL scheme.
    let prefixes = ["/api/", "/rest/", "/v1/", "/v2/", "/v3/"];
    let mut pos = 0usize;
    while pos < run.len() {
        let rest = &run[pos..];
        let mut best: Option<(usize, usize)> = None;
        for p in prefixes {
            if let Some(idx) = rest.find(p)
                && best.is_none_or(|(b_idx, _)| idx < b_idx)
            {
                best = Some((idx, p.len()));
            }
        }
        let Some((rel, prefix_len)) = best else {
            break;
        };
        let route_start = pos + rel;
        // Skip matches embedded inside a full `http(s)://...` URL host/path already handled above
        // or inside filesystem paths like `vendor/api/...` or `src/api/...`.
        let preceded_by_ident = route_start > 0
            && run.as_bytes()[route_start - 1].is_ascii_alphanumeric();
        let after_prefix = &run[route_start + prefix_len..];

        // Find end of route token
        let mut end_rel = after_prefix
            .find(|c: char| {
                !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '{' | '}' | ':'))
            })
            .unwrap_or(after_prefix.len());

        // Split before any concatenated route prefix or scheme inside the same Go `.rodata` run.
        for boundary in ["/api/", "/rest/", "/v1/", "/v2/", "/v3/", "http://", "https://"] {
            if let Some(b_idx) = after_prefix[..end_rel].find(boundary) {
                end_rel = end_rel.min(b_idx);
            }
        }

        let candidate = &run[route_start..route_start + prefix_len + end_rel];
        if !preceded_by_ident
            && let Some(clean) = normalize_native_binary_route(candidate)
        {
            endpoints.insert(clean);
        } else if preceded_by_ident {
            // Even when Go packed two strings back-to-back (e.g. `foo/rest/system/status`),
            // accept `/rest/` or `/api/` if the preceding char is not part of a URL or file path
            // and the candidate itself is a clean route.
            let prev_slice = &run[..route_start];
            let is_url_or_fs_path = prev_slice.ends_with("http:/")
                || prev_slice.ends_with("https:/")
                || prev_slice.ends_with(".com")
                || prev_slice.ends_with(".org")
                || prev_slice.ends_with(".net")
                || prev_slice.ends_with(".io")
                || prev_slice.ends_with(".dev")
                || prev_slice.ends_with("googleapis")
                || prev_slice.ends_with("src")
                || prev_slice.ends_with("pkg")
                || prev_slice.ends_with("lib")
                || prev_slice.ends_with("internal")
                || prev_slice.ends_with("vendor")
                || prev_slice.ends_with("tauri-apps")
                || prev_slice.ends_with("node_modules");
            if !is_url_or_fs_path
                && (candidate.starts_with("/api/") || candidate.starts_with("/rest/"))
                && let Some(clean) = normalize_native_binary_route(candidate)
            {
                endpoints.insert(clean);
            }
        }

        pos = route_start + prefix_len + end_rel.max(1);
    }

    // 3. Extract templated REST routes containing `/{param}` segments (common in Rust Actix/Axum
    // and Go Gin/Chi/OpenAPI servers without an `/api/` prefix, e.g. `/indexes/{index_uid}/search`,
    // `/{index_uid}/documents`, `/application/{id}/message`, `/client/{id}/elevate`).
    if run.contains("/{") {
        scan_templated_native_routes(run, endpoints);
    }

    // 4. Extract standard Go/Rust HTTP monitoring & health endpoints (`/varz`, `/healthz`,
    // `/connz`, `/metrics`, etc.) used by servers like NATS without `/api/` prefixes.
    if has_monitoring {
        scan_native_monitoring_routes(run, endpoints);
    }
}

fn scan_templated_native_routes(run: &str, endpoints: &mut BTreeSet<String>) {
    let bytes = run.as_bytes();
    let mut pos = 0usize;
    while pos < run.len() {
        let Some(rel) = run[pos..].find("/{") else {
            break;
        };
        let slash_pos = pos + rel;
        let param_start = slash_pos + 2;
        let Some(close_rel) = run[param_start..].find('}') else {
            break;
        };
        let close_pos = param_start + close_rel;
        let param = &run[param_start..close_pos];

        // Require a clean snake_case identifier inside `{...}` (e.g. `id`, `index_uid`).
        let valid_param = (2..=24).contains(&param.len())
            && param.as_bytes()[0].is_ascii_lowercase()
            && param
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !valid_param {
            pos = slash_pos + 2;
            continue;
        }

        // Look backwards for at most one clean lowercase static prefix segment (`/indexes`, `/application`).
        let mut route_start = slash_pos;
        if slash_pos >= 3 {
            let mut back = slash_pos;
            while back > 0
                && (bytes[back - 1].is_ascii_lowercase()
                    || bytes[back - 1].is_ascii_digit()
                    || matches!(bytes[back - 1], b'-' | b'_'))
            {
                back -= 1;
            }
            if back > 0
                && bytes[back - 1] == b'/'
                && slash_pos - back >= 2
                && slash_pos - back <= 24
                && bytes[back].is_ascii_lowercase()
            {
                let candidate_start = back - 1;
                // Avoid grabbing URL hosts or filesystem roots like `.com/foo/{id}` or `/etc/foo/{id}`.
                let prev_is_url = candidate_start >= 4
                    && (run[..candidate_start].ends_with(".com")
                        || run[..candidate_start].ends_with(".org")
                        || run[..candidate_start].ends_with(".net")
                        || run[..candidate_start].ends_with(".io")
                        || run[..candidate_start].ends_with(".dev"));
                if !prev_is_url {
                    route_start = candidate_start;
                }
            }
        }

        // Look forwards for up to 2 trailing lowercase static segments (e.g. `/documents/fetch`).
        let mut route_end = close_pos + 1;
        let mut trailing_segs = 0usize;
        while route_end < run.len() && bytes[route_end] == b'/' && trailing_segs < 2 {
            // Stop before a concatenated template segment `/{...}` or scheme.
            if run[route_end..].starts_with("/{")
                || run[route_end..].starts_with("/http://")
                || run[route_end..].starts_with("/https://")
            {
                break;
            }
            let seg_start = route_end + 1;
            let mut seg_end = seg_start;
            while seg_end < run.len()
                && (bytes[seg_end].is_ascii_alphanumeric()
                    || matches!(bytes[seg_end], b'-' | b'_'))
            {
                seg_end += 1;
            }
            if seg_end == seg_start {
                break;
            }
            let seg = &run[seg_start..seg_end];
            if !seg.as_bytes()[0].is_ascii_lowercase() || seg.len() > 24 {
                break;
            }
            // Reject glued trailing Rust/Go keywords when the segment isn't separated by delimiter/EOF
            if seg.bytes().any(|b| b.is_ascii_uppercase()) {
                break;
            }
            route_end = seg_end;
            trailing_segs += 1;
        }

        let candidate = &run[route_start..route_end];
        if let Some(clean) = normalize_native_binary_route(candidate) {
            endpoints.insert(clean);
        }

        pos = close_pos + 1;
    }
}

fn extract_native_url_candidate(
    raw: &str,
    origins: &mut BTreeSet<String>,
    endpoints: &mut BTreeSet<String>,
) {
    // Handle `http://127.0.0.1:8090not` where Go glued trailing letters onto a port number.
    let trimmed = trim_glued_port_suffix(raw).trim_end_matches(['.', ',', ';', ':', '/', ')']);
    let Ok(u) = url::Url::parse(trimmed) else {
        return;
    };
    if !matches!(u.scheme(), "http" | "https") {
        return;
    }
    let Some(host) = u.host_str() else {
        return;
    };

    // Allow explicit loopback API origins with a port (e.g. `http://127.0.0.1:8384`).
    let is_loopback_with_port = matches!(host, "127.0.0.1" | "localhost") && u.port().is_some();
    if !is_loopback_with_port
        && (!is_clean_native_binary_host(host) || is_ignored_native_binary_host(host))
    {
        return;
    }

    let path = u.path();
    let lower_path = path.to_ascii_lowercase();
    if is_archive_path(&lower_path)
        || lower_path.ends_with(".html")
        || lower_path.ends_with(".htm")
        || lower_path.ends_with(".md")
        || lower_path.ends_with(".txt")
        || lower_path.ends_with(".js")
        || lower_path.ends_with(".css")
        || lower_path.ends_with(".svg")
        || lower_path.ends_with(".png")
        || lower_path.ends_with(".jpg")
        || lower_path.ends_with(".crl")
        || lower_path.ends_with(".der")
        || lower_path.ends_with(".dtd")
        || lower_path.ends_with(".xsd")
        || lower_path.ends_with(".proto")
        || lower_path.contains("/dist/assets/")
        || lower_path.contains("/dist/libs/")
    {
        return;
    }

    origins.insert(u.origin().ascii_serialization());

    if NATIVE_MONITORING_ROUTES.contains(&path) {
        endpoints.insert(path.to_string());
    } else if (path.starts_with("/api/")
        || path.starts_with("/rest/")
        || path.starts_with("/v1/")
        || path.starts_with("/v2/")
        || path.starts_with("/v3/"))
        && let Some(clean) = normalize_native_binary_route(path)
    {
        endpoints.insert(clean);
    }
}

/// Validates that a host extracted from a native binary is a clean public domain or IPv4 address,
/// rejecting Go/Rust `.rodata` glued suffixes (e.g. `127.0.0.1application`, `ocsp.accv.es0`,
/// `accounts.google.comerror`, `huggingface.couser-agentauthorization`, `local-tailscaled.sockhpke`).
fn is_clean_native_binary_host(host: &str) -> bool {
    if !is_valid_http_host(host) || host.len() > 80 {
        return false;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.len() > 40) {
        return false;
    }
    let tld = labels.last().copied().unwrap_or("");
    // Reject non-alphabetic TLDs (e.g. `es0`, `1application`, `comoauth2`, `couser-agentauthorization`).
    if !(2..=10).contains(&tld.len()) || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    !is_malformed_pseudo_tld(tld)
}

fn trim_glued_port_suffix(raw: &str) -> &str {
    let scheme_end = if raw.starts_with("https://") {
        8
    } else if raw.starts_with("http://") {
        7
    } else {
        return raw;
    };
    let rest = &raw[scheme_end..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some(colon) = authority.rfind(':') {
        let port_part = &authority[colon + 1..];
        let digits_len = port_part.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len > 0 && digits_len < port_part.len() {
            return &raw[..scheme_end + colon + 1 + digits_len];
        }
    }
    raw
}

fn is_ignored_native_binary_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if is_ignored_desktop_host(&h) {
        return true;
    }
    if h.starts_with("192.0.2.")
        || h.starts_with("198.51.100.")
        || h.starts_with("203.0.113.")
        || h.starts_with("169.254.")
        || h.starts_with("10.")
        || h.starts_with("192.168.")
        || h.starts_with("docs.")
        || h.starts_with("crl.")
        || h.starts_with("ocsp.")
    {
        return true;
    }
    let blocked_domains = [
        "go.dev",
        "golang.org",
        "protobuf.dev",
        "rust-lang.org",
        "crates.io",
        "docs.rs",
        "swift.org",
        "llvm.org",
        "gnu.org",
        "apache.org",
        "opensource.org",
        "creativecommons.org",
        "spdx.org",
        "mit-license.org",
        "ietf.org",
        "rfc-editor.org",
        "unicode.org",
        "whatwg.org",
        "iana.org",
        "oasis-open.org",
        "purl.org",
        "dublincore.org",
        "xml.org",
        "cyclonedx.org",
        "collada.org",
        "opengis.net",
        "topografix.com",
        "garmin.com",
        "wikipedia.org",
        "microsoft.com",
        "learn.microsoft.com",
        "swagger.io",
        "fishshell.com",
        "adobe.com",
        "prismjs.com",
        "9p.io",
        "earth.google.com",
        "qr.swtch.com",
        "cel.dev",
        "letsencrypt.org",
        "github.com",
        "github.io",
        "fb.me",
        "git.io",
        "dub.sh",
        "gorm.io",
        "mui.com",
        "react.dev",
        "reactrouter.com",
        "schemas.openid.net",
        "opentelemetry.io",
    ];
    blocked_domains
        .iter()
        .any(|d| h == *d || (h.ends_with(d) && h.as_bytes().get(h.len() - d.len() - 1) == Some(&b'.')))
}

fn is_rust_source_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    if lower.ends_with(".rs") || lower.starts_with("mod.rs") || lower.starts_with("lib.rs") || lower.starts_with("main.rs") {
        return true;
    }
    if let Some(pos) = lower.find(".rs") {
        let after = &seg[pos + 3..];
        if after.is_empty()
            || !after.as_bytes()[0].is_ascii_alphabetic()
            || after.as_bytes()[0].is_ascii_uppercase()
        {
            return true;
        }
    }
    false
}

fn normalize_native_binary_route(raw: &str) -> Option<String> {
    if !raw.starts_with('/') {
        return None;
    }
    let path_only = raw.split(['?', '#']).next()?;
    let trimmed = path_only.trim_end_matches('/');
    if trimmed.len() < 5 || trimmed.len() > 80 {
        return None;
    }

    let trimmed_lower = trimmed.to_ascii_lowercase();
    // Filter Azure Storage REST documentation paths embedded in Azure SDKs (`rclone`, etc.)
    // and Rust source tree paths (`src/*.rs`, `mod.rs*`).
    if trimmed_lower.starts_with("/rest/api/storageservices")
        || trimmed_lower.contains("/src/") && trimmed_lower.contains(".rs")
    {
        return None;
    }

    let raw_segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if raw_segs.len() < 2 || raw_segs.len() > 6 {
        return None;
    }

    let mut clean_segs: Vec<String> = Vec::with_capacity(raw_segs.len());
    let mut has_param_seg = false;
    let mut has_static_seg = false;
    for (idx, seg) in raw_segs.iter().enumerate() {
        let is_last = idx + 1 == raw_segs.len();
        if is_rust_source_segment(seg) {
            return None;
        }
        let seg_str = if is_last {
            trim_glued_binary_segment_suffix(seg)?
        } else {
            *seg
        };

        if seg_str.is_empty()
            || seg_str.len() > 32
            || seg_str.contains("..")
            || seg_str.starts_with(['-', '.'])
            || seg_str.ends_with(['-', '.'])
            || is_rust_source_segment(seg_str)
        {
            return None;
        }

        // Convert `:param` style (e.g. `/rest/config/folders/:id`) to `{id}`
        if let Some(param_name) = seg_str.strip_prefix(':') {
            if param_name.is_empty()
                || !param_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return None;
            }
            has_param_seg = true;
            clean_segs.push(format!("{{{param_name}}}"));
            continue;
        }

        // Keep valid `{param}` template segments
        if let Some(param_name) = seg_str.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            if param_name.is_empty()
                || !param_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return None;
            }
            has_param_seg = true;
            clean_segs.push(format!("{{{param_name}}}"));
            continue;
        }

        // Reject unmatched braces or colons in static segments
        if seg_str.contains('{') || seg_str.contains('}') || seg_str.contains(':') {
            return None;
        }

        // Reject Go package/type symbol references like `log.Error` or `render.Error`.
        if let Some((_, after_dot)) = seg_str.split_once('.')
            && after_dot
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_uppercase)
        {
            return None;
        }

        // Reject glued digit+word suffixes like `v3.0cannot` or `DV90loading`.
        if has_glued_digit_word(seg_str) {
            return None;
        }

        let lower = seg_str.to_ascii_lowercase();
        if lower == "dist"
            || lower == "dtd"
            || lower.contains("panic")
            || lower.contains(".init")
            || lower.contains(".proto")
            || is_archive_path(&lower)
            || lower.ends_with(".js")
            || lower.ends_with(".css")
            || lower.ends_with(".png")
            || lower.ends_with(".jpg")
            || lower.ends_with(".jpeg")
            || lower.ends_with(".svg")
            || lower.ends_with(".ico")
            || lower.ends_with(".html")
            || lower.ends_with(".htm")
            || lower.ends_with(".map")
            || lower.ends_with(".dtd")
            || lower.ends_with(".xsd")
            || lower.ends_with(".txt")
            || lower.ends_with(".md")
            || lower.ends_with(".json")
            || lower.ends_with(".xml")
            || lower.ends_with(".crl")
            || lower.ends_with(".der")
            || lower.ends_with(".sql")
            || lower.ends_with(".proto")
            || lower.ends_with(".go")
            || lower.ends_with(".rs")
        {
            return None;
        }

        // Reject compiler/binary noise segments containing runs of 3+ uppercase letters
        // (e.g. `LOGINPLAINlabel`, `RECORD_ID`, `INNER`) or long glued mixed-case runs
        // (e.g. `pausepreviousBlocksHash`, `Type_PrimitiveType.Enum`).
        let max_upper_run = longest_ascii_upper_run(seg_str);
        if max_upper_run >= 3 {
            return None;
        }
        let has_upper = seg_str.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = seg_str.bytes().any(|b| b.is_ascii_lowercase());
        if seg_str.len() > 18 && has_upper && has_lower {
            return None;
        }

        // Reject segments that look like x86-64 inline string fragments ending with a single
        // stray uppercase REX prefix byte (e.g. `feedH`, `liceH`).
        let bytes = seg_str.as_bytes();
        if bytes.len() >= 2
            && bytes[bytes.len() - 1].is_ascii_uppercase()
            && bytes[bytes.len() - 2].is_ascii_lowercase()
        {
            return None;
        }

        // Reject segments with invalid characters
        if !seg_str
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return None;
        }

        has_static_seg = true;
        clean_segs.push(seg_str.to_string());
    }

    if clean_segs.len() < 2 || !has_static_seg {
        return None;
    }

    let first = clean_segs[0].as_str();
    let is_standard_api_prefix = matches!(first, "api" | "rest" | "v1" | "v2" | "v3");
    let is_fs_prefix = matches!(
        first,
        "etc" | "usr" | "var" | "tmp" | "home" | "proc" | "sys" | "dev" | "opt" | "bin" | "lib"
            | "src" | "pkg"
    );
    if !is_standard_api_prefix && (!has_param_seg || is_fs_prefix) {
        return None;
    }

    Some(format!("/{}", clean_segs.join("/")))
}

/// Returns `true` when a segment contains a digit immediately followed by 3+ ASCII lowercase
/// letters (e.g. `v3.0cannot`, `DV90loading`), characteristic of concatenated `.rodata` strings.
fn has_glued_digit_word(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i].is_ascii_digit() {
            let lower_run = bytes[i + 1..]
                .iter()
                .take_while(|b| b.is_ascii_lowercase())
                .count();
            if lower_run >= 3 {
                return true;
            }
        }
    }
    false
}

/// Trims Go/Rust `.rodata` glued suffixes from the final path segment (e.g. `heapprofShutting` ->
/// `heapprof`, `fileHost` -> `file`, `deviceAccess-Control-Allow-Methods` -> `device`,
/// `langX-Syncthing-ID` -> `lang`, `embeddingsFound` -> `embeddings`, `searchSearch` -> `search`,
/// `downloaddownload` -> `download`, `itemsprotobytes` -> `items`, `2.0The` -> `2.0`,
/// `field_info.protoerror` -> `None`).
/// Returns `None` if the segment is pure binary noise.
fn trim_glued_binary_segment_suffix(seg: &str) -> Option<&str> {
    if seg.starts_with('{') || seg.starts_with(':') {
        return Some(seg);
    }

    // Trim glued HTTP CORS header suffix (`Access-Control-*`) regardless of preceding separator.
    if let Some(idx) = seg.find("Access-Control-") {
        let prefix = seg[..idx].trim_end_matches(['-', '_', '.']);
        return if prefix.len() >= 2 {
            Some(prefix)
        } else {
            None
        };
    }

    // Reject or trim Go/Rust `.rodata` glued protobuf/error/runtime suffixes
    // (e.g. `itemsprotobytes` -> `items`, `tokenfailed` -> `token`, `modelsmethod` -> `models`,
    // `querystartup` -> `query`, `iamdatabase` -> `iam`, `publicKeyinvalid` -> `publicKey`,
    // `tokenssh` -> `token`, `logscore` -> `logs`).
    let lower = seg.to_ascii_lowercase();
    if lower.ends_with(".protobytes") || lower.ends_with(".protoerror") {
        return None;
    }
    if lower == "tokenssh" {
        return Some(&seg[..5]);
    }
    if lower == "logscore" {
        return Some(&seg[..4]);
    }
    for glued in [
        "protobytes",
        "protoerror",
        "failed",
        "invalid",
        "startup",
        "database",
        "method",
        "timeout",
    ] {
        if lower.ends_with(glued) {
            let raw_prefix = &seg[..seg.len() - glued.len()];
            // Do not trim hyphenated/underscored valid identifiers like `is_invalid` or `http-method`.
            if raw_prefix.ends_with(['-', '_', '.']) {
                continue;
            }
            if raw_prefix.len() >= 3 {
                return Some(raw_prefix);
            }
            return None;
        }
    }

    // Trim exact doubled lowercase words from Go `.rodata` (e.g. `downloaddownload` -> `download`).
    if seg.len() >= 8
        && seg.len().is_multiple_of(2)
        && seg.bytes().all(|b| b.is_ascii_lowercase())
    {
        let half = seg.len() / 2;
        if seg[..half] == seg[half..] {
            return Some(&seg[..half]);
        }
    }

    let bytes = seg.as_bytes();
    // Look for a digit-to-uppercase or lowercase-to-uppercase boundary indicating a glued
    // Go/Rust string literal, HTTP header, or error message (e.g. `2.0The`, `heapprofShutting`,
    // `fileHost`, `embeddingsFound`).
    for i in 2..bytes.len() {
        if bytes[i - 1].is_ascii_digit() && bytes[i].is_ascii_uppercase() {
            let tail = &seg[i..];
            if tail.len() == 1 {
                return None;
            }
            let prefix = seg[..i].trim_end_matches(['-', '_', '.']);
            return if prefix.len() >= 2 {
                Some(prefix)
            } else {
                None
            };
        }
        if bytes[i - 1].is_ascii_lowercase() && bytes[i].is_ascii_uppercase() {
            let tail = &seg[i..];
            // Single trailing uppercase char (`feedH`, `liceH`) is x86-64 machine code noise:
            // reject the whole candidate rather than guessing a truncated word.
            if tail.len() == 1 {
                return None;
            }
            // If the tail starts with an HTTP header, multi-cap acronym, duplicate word
            // (e.g. `searchSearch`), or capitalized status/error/prose word glued onto a
            // lowercase route segment, trim at the boundary.
            let is_glued_tail = tail.contains('-')
                || tail.bytes().take(2).all(|b| b.is_ascii_uppercase())
                || (i >= 4 && tail.eq_ignore_ascii_case(&seg[..i]))
                || matches!(
                    tail,
                    "The"
                        | "This"
                        | "That"
                        | "There"
                        | "These"
                        | "When"
                        | "Where"
                        | "Which"
                        | "While"
                        | "Must"
                        | "Should"
                        | "Please"
                        | "Note"
                        | "Warning"
                        | "Fatal"
                        | "Panic"
                        | "Host"
                        | "Error"
                        | "Invalid"
                        | "Shutting"
                        | "Received"
                        | "Total"
                        | "Failed"
                        | "Content"
                        | "Access"
                        | "Origin"
                        | "Found"
                        | "Not"
                        | "Cannot"
                        | "Unable"
                        | "Missing"
                        | "Unknown"
                        | "Bad"
                        | "Expected"
                        | "Unexpected"
                        | "Timeout"
                        | "Internal"
                        | "Unauthorized"
                        | "Forbidden"
                        | "Conflict"
                )
                || tail.starts_with("Access-Control")
                || tail.starts_with("Content-Type")
                || tail.starts_with("Authorization")
                || tail.starts_with("User-Agent")
                || tail.starts_with("Cache-Control")
                || tail.starts_with("X-Frame")
                || tail.starts_with("X-Syncthing")
                || tail.starts_with("X-Accel")
                || tail.starts_with("CSRF")
                || tail.starts_with("GUI")
                || tail.starts_with("SQL");
            if is_glued_tail {
                return Some(&seg[..i]);
            }
        }
    }

    Some(seg)
}

fn longest_ascii_upper_run(s: &str) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for b in s.bytes() {
        if b.is_ascii_uppercase() {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
    }
    best
}

fn is_top_level_macos_executable_path(norm: &str, lower: &str) -> bool {
    if norm.ends_with('/') || is_nested_macos_subbundle(lower) {
        return false;
    }
    if let Some(pos) = lower.find(".app/contents/macos/") {
        let rest = &norm[pos + ".app/contents/macos/".len()..];
        !rest.is_empty() && !rest.contains('/')
    } else {
        false
    }
}

/// Synthesizes a [`TargetSpec`] (`TargetKind::Desktop`) from standard `org.freedesktop.DBus.Introspectable` XML (`CleanRoom`).
pub fn synthesize_from_dbus_xml(
    cli_name: &str,
    source_name: &str,
    xml: &str,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let node_name = extract_xml_attr(xml, "node", "name").unwrap_or_else(|| "/".to_string());
    let base_url = format!("dbus://session{node_name}");

    let iface_re = Regex::new(r#"(?s)<interface\b([^>]*)>(.*?)</interface>"#).map_err(|e| {
        ToolError::new(ErrorKind::Internal, format!("regex error: {e}"))
    })?;
    let method_re = Regex::new(r#"(?s)<method\b([^>]*)>(.*?)</method>"#).map_err(|e| {
        ToolError::new(ErrorKind::Internal, format!("regex error: {e}"))
    })?;
    let self_closing_method_re = Regex::new(r#"<method\b([^/>]*)/>"#).map_err(|e| {
        ToolError::new(ErrorKind::Internal, format!("regex error: {e}"))
    })?;
    let arg_re = Regex::new(r#"<arg\b([^>]*)/?>"#).map_err(|e| {
        ToolError::new(ErrorKind::Internal, format!("regex error: {e}"))
    })?;

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();
    let mut seen_commands = reserved_cli_commands();

    for icap in iface_re.captures_iter(xml) {
        let iface_attrs = icap.get(1).map_or("", |m| m.as_str());
        let iface_body = icap.get(2).map_or("", |m| m.as_str());
        let Some(iface_name) = attr_value(iface_attrs, "name") else {
            continue;
        };

        // Skip boilerplate standard D-Bus meta-interfaces
        if matches!(
            iface_name.as_str(),
            "org.freedesktop.DBus.Introspectable"
                | "org.freedesktop.DBus.Peer"
                | "org.freedesktop.DBus.Properties"
        ) {
            continue;
        }

        let short_iface = iface_name.rsplit('.').next().unwrap_or(&iface_name);
        let mut iface_kebab = sanitize_desktop_token(&to_kebab_case(short_iface));
        if is_reserved_top_level(&iface_kebab) {
            iface_kebab = format!("dbus-{iface_kebab}");
        }

        // Paired <method ...>...</method>
        for mcap in method_re.captures_iter(iface_body) {
            let m_attrs = mcap.get(1).map_or("", |m| m.as_str());
            let m_body = mcap.get(2).map_or("", |m| m.as_str());
            let Some(method_name) = attr_value(m_attrs, "name") else {
                continue;
            };

            let mut params = Vec::new();
            let mut output_fields = Vec::new();
            let mut seen_flags = reserved_global_flags();

            for (arg_idx, acap) in arg_re.captures_iter(m_body).enumerate() {
                let a_attrs = acap.get(1).map_or("", |m| m.as_str());
                let arg_name = attr_value(a_attrs, "name")
                    .unwrap_or_else(|| format!("arg{arg_idx}"));
                let sig = attr_value(a_attrs, "type").unwrap_or_else(|| "s".to_string());
                let direction = attr_value(a_attrs, "direction").unwrap_or_else(|| "in".to_string());

                if direction == "out" {
                    output_fields.push(dbus_sig_to_output_field(&arg_name, &sig));
                } else {
                    let cli_flag = unique_param_flag(&arg_name, &mut seen_flags);
                    params.push(ParamSpec {
                        default: None,
                        cli_flag,
                        name: arg_name,
                        location: ParamLocation::Body,
                        param_type: dbus_sig_to_param_type(&sig),
                        required: true,
                        description: Some(format!("D-Bus argument (type '{sig}')")),
                    });
                }
            }

            push_dbus_endpoint(
                &mut ledger,
                &mut endpoints,
                &mut seen_commands,
                source_name,
                &iface_name,
                &iface_kebab,
                &method_name,
                params,
                output_fields,
            );
        }

        // Self-closing <method name="Ping"/>
        for mcap in self_closing_method_re.captures_iter(iface_body) {
            let m_attrs = mcap.get(1).map_or("", |m| m.as_str());
            let Some(method_name) = attr_value(m_attrs, "name") else {
                continue;
            };
            push_dbus_endpoint(
                &mut ledger,
                &mut endpoints,
                &mut seen_commands,
                source_name,
                &iface_name,
                &iface_kebab,
                &method_name,
                Vec::new(),
                Vec::new(),
            );
        }
    }

    if endpoints.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "D-Bus introspection XML contains no non-meta interface methods",
        ));
    }

    endpoints.sort_by(|a, b| a.command_path.cmp(&b.command_path));

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!("Desktop CLI synthesized from D-Bus introspection '{source_name}'"),
            kind: TargetKind::Desktop,
            policy,
            base_url,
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

#[allow(clippy::too_many_arguments)]
fn push_dbus_endpoint(
    ledger: &mut EvidenceLedger,
    endpoints: &mut Vec<EndpointSpec>,
    seen_commands: &mut BTreeSet<String>,
    source_name: &str,
    iface_name: &str,
    iface_kebab: &str,
    method_name: &str,
    params: Vec<ParamSpec>,
    output_fields: Vec<OutputField>,
) {
    let method_kebab = sanitize_desktop_token(&to_kebab_case(method_name));
    let command_path = unique_desktop_command_path(iface_kebab, &method_kebab, seen_commands);
    let (effects, destructive) = classify_desktop_method_effects(method_name);
    let path_template = format!("/{iface_name}/{method_name}");

    let rec = EvidenceRecord::new(
        SourceKind::DesktopIpc,
        format!("{source_name}#{iface_name}.{method_name}"),
        format!("D-Bus {iface_name}.{method_name}"),
        Confidence::Verified,
        serde_json::json!({
            "transport": "dbus",
            "interface": iface_name,
            "method": method_name,
        }),
    );
    let ev_id = ledger.insert(rec);

    endpoints.push(EndpointSpec {
        command_path,
        description: format!("Invoke D-Bus method {iface_name}.{method_name}"),
        method: "DBUS_CALL".to_string(),
        path_template,
        effects,
        output_kind: OutputKind::Data,
        cardinality: Some(Cardinality::Single),
        pagination: None,
        destructive,
        idempotency_header: None,
        static_headers: Vec::new(),
        params,
        output_fields,
        media_type: None,
        evidence_ids: vec![ev_id],
    });
}

/// Synthesizes a [`TargetSpec`] (`TargetKind::Desktop`) from a macOS `.sdef` AppleScript scripting
/// dictionary XML (`CleanRoom`).
pub fn synthesize_from_sdef_xml(
    cli_name: &str,
    source_name: &str,
    xml: &str,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let title = extract_xml_attr(xml, "dictionary", "title").unwrap_or_else(|| cli_name.to_string());

    let cmd_re = Regex::new(r#"(?s)<command\b([^>]*)>(.*?)</command>"#).map_err(|e| {
        ToolError::new(ErrorKind::Internal, format!("regex error: {e}"))
    })?;
    let self_closing_cmd_re = Regex::new(r#"<command\b([^/>]*)/>"#).map_err(|e| {
        ToolError::new(ErrorKind::Internal, format!("regex error: {e}"))
    })?;
    let param_re = Regex::new(r#"<parameter\b([^>]*)/?>"#).map_err(|e| {
        ToolError::new(ErrorKind::Internal, format!("regex error: {e}"))
    })?;
    let direct_re = Regex::new(r#"<direct-parameter\b([^>]*)/?>"#).map_err(|e| {
        ToolError::new(ErrorKind::Internal, format!("regex error: {e}"))
    })?;
    let result_re = Regex::new(r#"<result\b([^>]*)/?>"#).map_err(|e| {
        ToolError::new(ErrorKind::Internal, format!("regex error: {e}"))
    })?;

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();
    let mut seen_commands = reserved_cli_commands();

    for ccap in cmd_re.captures_iter(xml) {
        let c_attrs = ccap.get(1).map_or("", |m| m.as_str());
        let c_body = ccap.get(2).map_or("", |m| m.as_str());
        let Some(cmd_name) = attr_value(c_attrs, "name") else {
            continue;
        };
        let cmd_desc = attr_value(c_attrs, "description")
            .unwrap_or_else(|| format!("Invoke AppleScript command '{cmd_name}'"));

        let mut params = Vec::new();
        let mut seen_flags = reserved_global_flags();
        if let Some(dcap) = direct_re.captures(c_body) {
            let d_attrs = dcap.get(1).map_or("", |m| m.as_str());
            let ptype = map_sdef_type(attr_value(d_attrs, "type").as_deref().unwrap_or("text"));
            let optional = attr_value(d_attrs, "optional").is_some_and(|v| v == "yes");
            let cli_flag = unique_param_flag("target", &mut seen_flags);
            params.push(ParamSpec {
                default: None,
                name: "target".to_string(),
                cli_flag,
                location: ParamLocation::Body,
                param_type: ptype,
                required: !optional,
                description: attr_value(d_attrs, "description")
                    .or_else(|| Some("Direct AppleScript parameter".to_string())),
            });
        }

        for pcap in param_re.captures_iter(c_body) {
            let p_attrs = pcap.get(1).map_or("", |m| m.as_str());
            let Some(pname) = attr_value(p_attrs, "name") else {
                continue;
            };
            let ptype = map_sdef_type(attr_value(p_attrs, "type").as_deref().unwrap_or("text"));
            let optional = attr_value(p_attrs, "optional").is_some_and(|v| v == "yes");
            let cli_flag = unique_param_flag(&pname, &mut seen_flags);
            params.push(ParamSpec {
                default: None,
                cli_flag,
                name: pname,
                location: ParamLocation::Body,
                param_type: ptype,
                required: !optional,
                description: attr_value(p_attrs, "description"),
            });
        }

        let mut output_fields = Vec::new();
        if let Some(rcap) = result_re.captures(c_body) {
            let r_attrs = rcap.get(1).map_or("", |m| m.as_str());
            let rtype = attr_value(r_attrs, "type").unwrap_or_else(|| "text".to_string());
            output_fields.push(OutputField {
                name: "result".to_string(),
                field_type: map_sdef_field_type(&rtype),
                nullable: false,
                enum_values: Vec::new(),
                items: None,
                fields: None,
            });
        }

        push_sdef_endpoint(
            &mut ledger,
            &mut endpoints,
            &mut seen_commands,
            source_name,
            &cmd_name,
            cmd_desc,
            params,
            output_fields,
        );
    }

    for ccap in self_closing_cmd_re.captures_iter(xml) {
        let c_attrs = ccap.get(1).map_or("", |m| m.as_str());
        let Some(cmd_name) = attr_value(c_attrs, "name") else {
            continue;
        };
        let cmd_desc = attr_value(c_attrs, "description")
            .unwrap_or_else(|| format!("Invoke AppleScript command '{cmd_name}'"));
        push_sdef_endpoint(
            &mut ledger,
            &mut endpoints,
            &mut seen_commands,
            source_name,
            &cmd_name,
            cmd_desc,
            Vec::new(),
            Vec::new(),
        );
    }

    if endpoints.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "macOS .sdef XML contains no <command> definitions",
        ));
    }

    endpoints.sort_by(|a, b| a.command_path.cmp(&b.command_path));

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!("macOS Desktop CLI synthesized from '{title}' (.sdef)"),
            kind: TargetKind::Desktop,
            policy,
            base_url: format!("sdef://{cli_name}"),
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

#[allow(clippy::too_many_arguments)]
fn push_sdef_endpoint(
    ledger: &mut EvidenceLedger,
    endpoints: &mut Vec<EndpointSpec>,
    seen_commands: &mut BTreeSet<String>,
    source_name: &str,
    cmd_name: &str,
    description: String,
    params: Vec<ParamSpec>,
    output_fields: Vec<OutputField>,
) {
    let base_cmd = sanitize_desktop_token(&to_kebab_case(cmd_name));
    let command_path = ensure_unique_command_path(&base_cmd, "sdef", seen_commands);
    let (effects, destructive) = classify_desktop_method_effects(cmd_name);

    let rec = EvidenceRecord::new(
        SourceKind::DesktopIpc,
        format!("{source_name}#command/{cmd_name}"),
        format!("AppleScript command '{cmd_name}'"),
        Confidence::Verified,
        serde_json::json!({
            "transport": "sdef",
            "command": cmd_name,
        }),
    );
    let ev_id = ledger.insert(rec);

    endpoints.push(EndpointSpec {
        command_path: command_path.clone(),
        description,
        method: "OSASCRIPT".to_string(),
        path_template: format!("/sdef/{}", command_path.replace(' ', "/")),
        effects,
        output_kind: OutputKind::Data,
        cardinality: Some(Cardinality::Single),
        pagination: None,
        destructive,
        idempotency_header: None,
        static_headers: Vec::new(),
        params,
        output_fields,
        media_type: None,
        evidence_ids: vec![ev_id],
    });
}

fn reserved_cli_commands() -> BTreeSet<String> {
    [
        "schema",
        "doctor",
        "completions",
        "mcp-serve",
        "auth",
        "auth status",
        "auth login",
        "auth logout",
        "auth profiles",
        "help",
        "version",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn is_reserved_top_level(token: &str) -> bool {
    matches!(
        token,
        "schema" | "doctor" | "completions" | "mcp-serve" | "auth" | "help" | "version"
    )
}

fn reserved_global_flags() -> BTreeSet<String> {
    [
        "--output",
        "--format",
        "--fields",
        "--jq",
        "--dry-run",
        "--yes",
        "--profile",
        "--base-url",
        "--quiet",
        "--verbose",
        "--help",
        "--version",
        "--json",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn sanitize_desktop_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "call".to_string()
    } else {
        trimmed
    }
}

/// Converts camelCase / PascalCase / delimited tokens into lowercase kebab-case
/// (e.g. `browserExtensionConnectorCloseSocket` -> `browser-extension-connector-close-socket`,
/// `getHTTPStatus` -> `get-http-status`, `app:openDialog` -> `app-open-dialog`).
fn kebab_desktop_token(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len() + 8);
    for (i, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() {
            let prev = i.checked_sub(1).and_then(|p| chars.get(p)).copied();
            let next = chars.get(i + 1).copied();
            let boundary = match prev {
                Some(p) if p.is_ascii_lowercase() || p.is_ascii_digit() => true,
                Some(p) if p.is_ascii_uppercase() => {
                    next.is_some_and(|n| n.is_ascii_lowercase())
                }
                _ => false,
            };
            if boundary && !out.is_empty() && !out.ends_with('-') {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "call".to_string()
    } else {
        trimmed
    }
}

fn unique_param_flag(raw_name: &str, seen_flags: &mut BTreeSet<String>) -> String {
    let base = sanitize_desktop_token(&to_kebab_case(raw_name));
    let candidate = format!("--{base}");
    if seen_flags.insert(candidate.clone()) {
        return candidate;
    }
    let prefixed = format!("--arg-{base}");
    if seen_flags.insert(prefixed.clone()) {
        return prefixed;
    }
    let mut suffix = 2usize;
    loop {
        let next = format!("--{base}-{suffix}");
        if seen_flags.insert(next.clone()) {
            return next;
        }
        suffix += 1;
    }
}

fn unique_desktop_command_path(
    group: &str,
    action: &str,
    seen_commands: &mut BTreeSet<String>,
) -> String {
    let mut g = sanitize_desktop_token(group);
    if is_reserved_top_level(&g) {
        g = format!("cmd-{g}");
    }
    let a = sanitize_desktop_token(action);
    let candidate = format!("{g} {a}");
    if seen_commands.insert(candidate.clone()) {
        return candidate;
    }
    let mut suffix = 2usize;
    loop {
        let next = format!("{g} {a}-{suffix}");
        if seen_commands.insert(next.clone()) {
            return next;
        }
        suffix += 1;
    }
}

fn ensure_unique_command_path(
    raw_path: &str,
    fallback_prefix: &str,
    seen_commands: &mut BTreeSet<String>,
) -> String {
    let tokens: Vec<String> = raw_path
        .split_whitespace()
        .map(sanitize_desktop_token)
        .filter(|t| !t.is_empty())
        .collect();
    let base = if tokens.is_empty() {
        format!("{fallback_prefix}-call")
    } else if is_reserved_top_level(&tokens[0]) {
        let mut adjusted = tokens;
        adjusted[0] = format!("{fallback_prefix}-{}", adjusted[0]);
        adjusted.join(" ")
    } else {
        tokens.join(" ")
    };

    if seen_commands.insert(base.clone()) {
        return base;
    }
    let mut suffix = 2usize;
    loop {
        let next = format!("{base}-{suffix}");
        if seen_commands.insert(next.clone()) {
            return next;
        }
        suffix += 1;
    }
}

fn encode_ipc_path_segment(channel: &str) -> String {
    channel
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':') {
                c
            } else {
                '-'
            }
        })
        .collect()
}

fn normalize_semver_version(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split_whitespace()
        .next()
        .unwrap_or("");
    if trimmed.is_empty() {
        return "0.1.0".to_string();
    }

    // Split numeric core (digits and '.') from optional prerelease/build suffix (e.g. "7.4b4" -> ("7.4", "b4")).
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let num_part = trimmed[..split_idx].trim_end_matches('.');
    let suffix_part = trimmed[split_idx..].trim_start_matches(['-', '+', '.']);

    let mut nums = num_part.split('.').filter(|s| !s.is_empty());
    let Some(major) = nums.next().and_then(|s| s.parse::<u64>().ok()) else {
        return "0.1.0".to_string();
    };
    let minor = nums.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let patch = nums.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);

    let pre: String = suffix_part
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches(['-', '.'])
        .to_string();

    if pre.is_empty() {
        format!("{major}.{minor}.{patch}")
    } else {
        format!("{major}.{minor}.{patch}-{pre}")
    }
}

fn host_matches_domain(h: &str, domain: &str) -> bool {
    h == domain
        || (h.len() > domain.len()
            && h.ends_with(domain)
            && h.as_bytes()[h.len() - domain.len() - 1] == b'.')
}

fn is_ignored_desktop_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if matches!(h.as_str(), "localhost" | "127.0.0.1" | "0.0.0.0" | "some.tld")
        || h.ends_with(".example")
        || h.ends_with(".test")
        || h.ends_with(".invalid")
        || h.ends_with(".local")
        || h.ends_with(".tld")
    {
        return true;
    }
    const IGNORED_DOMAINS: &[&str] = &[
        "example.com",
        "example.org",
        "w3.org",
        "xmlsoap.org",
        "apple.com",
        "mozilla.org",
        "apache.org",
        "ns.adobe.com",
        "npmjs.org",
        "json-schema.org",
        "schema.org",
        "liberapay.com",
        "opencollective.com",
        "paypal.me",
        "patreon.com",
        "ko-fi.com",
        "discord.gg",
        "t.me",
        "reddit.com",
        "twitter.com",
        "instagram.com",
        "threads.net",
        "stackoverflow.com",
        "choosealicense.com",
        "unlicense.org",
        "lwn.net",
        "in.appcenter.ms",
        "cdn.jsdelivr.net",
        "openfontlicense.org",
        "google-analytics.com",
        "cleaninsights.org",
        "ftp.gnome.org",
        "download.qemu.org",
        "gnupg.org",
        "codemirror.net",
        "momentjs.com",
        "unicode.org",
        "learn.microsoft.com",
        "swagger.io",
        "fishshell.com",
    ];
    IGNORED_DOMAINS.iter().any(|d| host_matches_domain(&h, d))
}

fn extract_clean_desktop_origins(routes: &[String]) -> Vec<String> {
    let mut origins = BTreeSet::new();
    for raw in routes {
        if let Ok(u) = url::Url::parse(raw)
            && matches!(u.scheme(), "http" | "https")
            && let Some(host) = u.host_str()
            && is_valid_http_host(host)
            && !is_ignored_desktop_host(host)
            && !is_archive_path(&u.path().to_ascii_lowercase())
        {
            origins.insert(u.origin().ascii_serialization());
        }
    }
    origins.into_iter().take(16).collect()
}

fn normalize_desktop_api_route(raw: &str) -> Option<String> {
    let path_raw = if raw.starts_with("http://") || raw.starts_with("https://") {
        let u = url::Url::parse(raw).ok()?;
        let host = u.host_str()?;
        if !is_valid_http_host(host) || is_ignored_desktop_host(host) {
            return None;
        }
        u.path().to_string()
    } else if raw.starts_with('/') {
        raw.split(['?', '#']).next()?.to_string()
    } else {
        return None;
    };

    let lower = path_raw.to_ascii_lowercase();
    if lower.is_empty()
        || lower == "/"
        || is_archive_path(&lower)
        || lower.ends_with(".js")
        || lower.ends_with(".css")
        || lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".svg")
        || lower.ends_with(".ico")
        || lower.ends_with(".html")
        || lower.ends_with(".map")
        || lower.ends_with(".dtd")
        || lower.ends_with(".xsd")
    {
        return None;
    }

    let segs: Vec<&str> = path_raw.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return None;
    }
    Some(format!("/{}", segs.join("/")))
}

// ---------------------------------------------------------------------------
// Pure-Rust bounded ZIP reader & macOS plist helpers for `.app.zip` / `.zip` / `.jar`
// ---------------------------------------------------------------------------

struct ZipEntryMeta {
    name: String,
    compression: u16,
    comp_size: u64,
    uncomp_size: u64,
    local_hdr_off: u64,
}

const ZIP_SIG_EOCD: u32 = 0x0605_4b50;
const ZIP_SIG_ZIP64_LOCATOR: u32 = 0x0706_4b50;
const ZIP_SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const ZIP_SIG_CD_HEADER: u32 = 0x0201_4b50;
const ZIP_SIG_LOCAL_HEADER: u32 = 0x0403_4b50;

fn normalize_zip_entry_name(name: &str) -> String {
    name.trim_start_matches("./").trim_start_matches('/').to_string()
}

fn is_ignored_macos_zip_path(norm: &str) -> bool {
    norm.starts_with("__MACOSX/") || norm.contains("/__MACOSX/")
}

fn is_nested_macos_subbundle(lower: &str) -> bool {
    lower.contains("/frameworks/")
        || lower.contains("/plugins/")
        || lower.contains("/xpcservices/")
        || lower.contains("/helpers/")
        || lower.contains("/library/")
        || lower.contains(".framework/")
        || lower.contains(".appex/")
        || lower.contains(".bundle/")
}

fn parse_zip_directory(source_name: &str, bytes: &[u8]) -> Result<Vec<ZipEntryMeta>, ToolError> {
    if bytes.len() < 22 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is too small to be a valid ZIP archive"),
        ));
    }

    let search_start = bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for pos in (search_start..=bytes.len() - 22).rev() {
        if read_u32_le(bytes, pos) == Some(ZIP_SIG_EOCD) {
            let comment_len = read_u16_le(bytes, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len == bytes.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
    }

    let eocd_pos = eocd_pos.ok_or_else(|| {
        ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is not a valid ZIP archive (missing EOCD record)"),
        )
    })?;

    let mut total_entries = u64::from(read_u16_le(bytes, eocd_pos + 10).unwrap_or(0));
    let mut cd_size = u64::from(read_u32_le(bytes, eocd_pos + 12).unwrap_or(0));
    let mut cd_offset = u64::from(read_u32_le(bytes, eocd_pos + 16).unwrap_or(0));

    // Handle ZIP64 EOCD locator when 32-bit fields overflow.
    if (total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF)
        && eocd_pos >= 20
    {
        let loc_pos = eocd_pos - 20;
        if read_u32_le(bytes, loc_pos) == Some(ZIP_SIG_ZIP64_LOCATOR)
            && let Some(z64_off) = read_u64_le(bytes, loc_pos + 8)
            && let Ok(z64_pos) = usize::try_from(z64_off)
            && read_u32_le(bytes, z64_pos) == Some(ZIP_SIG_ZIP64_EOCD)
            && z64_pos + 56 <= bytes.len()
        {
            total_entries = read_u64_le(bytes, z64_pos + 32).unwrap_or(total_entries);
            cd_size = read_u64_le(bytes, z64_pos + 40).unwrap_or(cd_size);
            cd_offset = read_u64_le(bytes, z64_pos + 48).unwrap_or(cd_offset);
        }
    }

    let cd_start = usize::try_from(cd_offset).map_err(|_| {
        ToolError::new(ErrorKind::Usage, format!("'{source_name}' has invalid ZIP central directory offset"))
    })?;
    let cd_len = usize::try_from(cd_size).map_err(|_| {
        ToolError::new(ErrorKind::Usage, format!("'{source_name}' has invalid ZIP central directory size"))
    })?;
    let cd_end = cd_start.checked_add(cd_len).ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, format!("'{source_name}' has overflowing ZIP central directory"))
    })?;
    if cd_end > bytes.len() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' has truncated ZIP central directory"),
        ));
    }

    let mut entries = Vec::new();
    let mut cursor = cd_start;
    let max_entries = usize::try_from(total_entries).unwrap_or(usize::MAX);

    while cursor + 46 <= cd_end && entries.len() < max_entries {
        if read_u32_le(bytes, cursor) != Some(ZIP_SIG_CD_HEADER) {
            break;
        }
        let compression = read_u16_le(bytes, cursor + 10).unwrap_or(0);
        let mut comp_size = u64::from(read_u32_le(bytes, cursor + 20).unwrap_or(0));
        let mut uncomp_size = u64::from(read_u32_le(bytes, cursor + 24).unwrap_or(0));
        let name_len = read_u16_le(bytes, cursor + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(bytes, cursor + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(bytes, cursor + 32).unwrap_or(0) as usize;
        let mut local_hdr_off = u64::from(read_u32_le(bytes, cursor + 42).unwrap_or(0));

        let name_start = cursor + 46;
        let name_end = name_start + name_len;
        let extra_end = name_end + extra_len;
        let next_cursor = extra_end + comment_len;
        if next_cursor > cd_end {
            break;
        }

        // Parse ZIP64 extra field (header ID 0x0001) if any field is sentinel 0xFFFFFFFF.
        if (uncomp_size == 0xFFFF_FFFF || comp_size == 0xFFFF_FFFF || local_hdr_off == 0xFFFF_FFFF)
            && let Some(extra) = bytes.get(name_end..extra_end)
        {
            let mut ep = 0usize;
            while ep + 4 <= extra.len() {
                let hid = read_u16_le(extra, ep).unwrap_or(0);
                let hsz = read_u16_le(extra, ep + 2).unwrap_or(0) as usize;
                let data_start = ep + 4;
                let data_end = data_start.saturating_add(hsz);
                if hid == 0x0001 && data_end <= extra.len() {
                    let mut fp = data_start;
                    if uncomp_size == 0xFFFF_FFFF && fp + 8 <= data_end {
                        uncomp_size = read_u64_le(extra, fp).unwrap_or(uncomp_size);
                        fp += 8;
                    }
                    if comp_size == 0xFFFF_FFFF && fp + 8 <= data_end {
                        comp_size = read_u64_le(extra, fp).unwrap_or(comp_size);
                        fp += 8;
                    }
                    if local_hdr_off == 0xFFFF_FFFF && fp + 8 <= data_end {
                        local_hdr_off = read_u64_le(extra, fp).unwrap_or(local_hdr_off);
                    }
                    break;
                }
                ep = data_end;
            }
        }

        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
        entries.push(ZipEntryMeta {
            name,
            compression,
            comp_size,
            uncomp_size,
            local_hdr_off,
        });
        cursor = next_cursor;
    }

    Ok(entries)
}

fn extract_zip_entry<'a>(
    archive: &'a [u8],
    meta: &ZipEntryMeta,
    max_bytes: usize,
) -> Option<Cow<'a, [u8]>> {
    extract_zip_entry_payload(
        archive,
        meta.local_hdr_off,
        meta.compression,
        meta.comp_size,
        meta.uncomp_size,
        max_bytes,
    )
}

fn extract_zip_entry_payload<'a>(
    archive: &'a [u8],
    local_hdr_off: u64,
    compression: u16,
    comp_size: u64,
    uncomp_size: u64,
    max_bytes: usize,
) -> Option<Cow<'a, [u8]>> {
    if uncomp_size > max_bytes as u64 {
        return None;
    }
    let lpos = usize::try_from(local_hdr_off).ok()?;
    if lpos + 30 > archive.len() || read_u32_le(archive, lpos) != Some(ZIP_SIG_LOCAL_HEADER) {
        return None;
    }
    let l_name_len = read_u16_le(archive, lpos + 26)? as usize;
    let l_extra_len = read_u16_le(archive, lpos + 28)? as usize;
    let data_start = lpos.checked_add(30)?.checked_add(l_name_len)?.checked_add(l_extra_len)?;
    let comp_len = usize::try_from(comp_size).ok()?;
    let data_end = data_start.checked_add(comp_len)?;
    let raw = archive.get(data_start..data_end)?;

    match compression {
        0 => Some(Cow::Borrowed(raw)),
        8 => {
            let mut decoder = DeflateDecoder::new(raw);
            let mut out = Vec::new();
            let limit = (max_bytes as u64).saturating_add(1);
            decoder.by_ref().take(limit).read_to_end(&mut out).ok()?;
            if out.len() > max_bytes {
                return None;
            }
            Some(Cow::Owned(out))
        }
        _ => None,
    }
}

fn extract_xml_plist_string(xml: &str, key: &str) -> Option<String> {
    let pat = format!(
        r"(?s)<key>\s*{}\s*</key>\s*<string>\s*([^<]*?)\s*</string>",
        regex::escape(key)
    );
    let re = Regex::new(&pat).ok()?;
    let val = re.captures(xml)?.get(1)?.as_str().trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_xml_plist_string_array(xml: &str, key: &str) -> Vec<String> {
    let pat = format!(
        r"(?s)<key>\s*{}\s*</key>\s*<array>(.*?)</array>",
        regex::escape(key)
    );
    let Ok(re) = Regex::new(&pat) else {
        return Vec::new();
    };
    let Ok(str_re) = Regex::new(r"(?s)<string>\s*([^<]+?)\s*</string>") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for cap in re.captures_iter(xml) {
        if let Some(body) = cap.get(1) {
            for scap in str_re.captures_iter(body.as_str()) {
                if let Some(m) = scap.get(1) {
                    let s = m.as_str().trim();
                    if !s.is_empty() {
                        out.push(s.to_string());
                    }
                }
            }
        }
    }
    out
}

fn read_be_uint_sized(bytes: &[u8], pos: usize, size: usize) -> Option<usize> {
    let slice = bytes.get(pos..pos.checked_add(size)?)?;
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    usize::try_from(val).ok()
}

fn read_bplist_count(bytes: &[u8], pos: usize, info: u8) -> Option<(usize, usize)> {
    if info < 0x0f {
        return Some((usize::from(info), pos.checked_add(1)?));
    }
    let int_marker = *bytes.get(pos.checked_add(1)?)?;
    if (int_marker >> 4) != 0x1 {
        return None;
    }
    let byte_len = 1usize.checked_shl(u32::from(int_marker & 0x0f))?;
    if byte_len > 8 {
        return None;
    }
    let val_pos = pos.checked_add(2)?;
    let count = read_be_uint_sized(bytes, val_pos, byte_len)?;
    Some((count, val_pos.checked_add(byte_len)?))
}

fn read_bplist_string_obj(
    bytes: &[u8],
    offset_table: usize,
    offset_size: usize,
    num_objects: usize,
    obj_idx: usize,
) -> Option<String> {
    if obj_idx >= num_objects {
        return None;
    }
    let obj_off = read_be_uint_sized(
        bytes,
        offset_table.checked_add(obj_idx.checked_mul(offset_size)?)?,
        offset_size,
    )?;
    let marker = *bytes.get(obj_off)?;
    let kind = marker >> 4;
    let info = marker & 0x0f;
    let (count, data_pos) = read_bplist_count(bytes, obj_off, info)?;
    match kind {
        0x5 => {
            let slice = bytes.get(data_pos..data_pos.checked_add(count)?)?;
            std::str::from_utf8(slice).ok().map(String::from)
        }
        0x6 => {
            let byte_len = count.checked_mul(2)?;
            let slice = bytes.get(data_pos..data_pos.checked_add(byte_len)?)?;
            let units: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

fn read_bplist_dict_entries(
    bytes: &[u8],
    offset_table: usize,
    offset_size: usize,
    ref_size: usize,
    num_objects: usize,
    obj_idx: usize,
) -> Option<Vec<(usize, usize)>> {
    if obj_idx >= num_objects {
        return None;
    }
    let obj_off = read_be_uint_sized(
        bytes,
        offset_table.checked_add(obj_idx.checked_mul(offset_size)?)?,
        offset_size,
    )?;
    let marker = *bytes.get(obj_off)?;
    if (marker >> 4) != 0xD {
        return None;
    }
    let (count, data_pos) = read_bplist_count(bytes, obj_off, marker & 0x0f)?;
    if count > 4096 {
        return None;
    }
    let vals_pos = data_pos.checked_add(count.checked_mul(ref_size)?)?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let k_ref = read_be_uint_sized(bytes, data_pos + i * ref_size, ref_size)?;
        let v_ref = read_be_uint_sized(bytes, vals_pos + i * ref_size, ref_size)?;
        out.push((k_ref, v_ref));
    }
    Some(out)
}

fn read_bplist_array_refs(
    bytes: &[u8],
    offset_table: usize,
    offset_size: usize,
    ref_size: usize,
    num_objects: usize,
    obj_idx: usize,
) -> Option<Vec<usize>> {
    if obj_idx >= num_objects {
        return None;
    }
    let obj_off = read_be_uint_sized(
        bytes,
        offset_table.checked_add(obj_idx.checked_mul(offset_size)?)?,
        offset_size,
    )?;
    let marker = *bytes.get(obj_off)?;
    if (marker >> 4) != 0xA {
        return None;
    }
    let (count, data_pos) = read_bplist_count(bytes, obj_off, marker & 0x0f)?;
    if count > 1024 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(read_be_uint_sized(bytes, data_pos + i * ref_size, ref_size)?);
    }
    Some(out)
}

/// Parses a real Apple `bplist00` top-level dictionary (`0xD_`) and nested `CFBundleURLTypes`
/// arrays/dicts. Returns `true` if the top-level object was a valid dictionary.
fn extract_bplist00_dict_macos_metadata(
    bytes: &[u8],
    app_name: &mut Option<String>,
    bundle_id: &mut Option<String>,
    version: &mut Option<String>,
    executable: &mut Option<String>,
    url_schemes: &mut BTreeSet<String>,
    api_routes: &mut BTreeSet<String>,
) -> bool {
    if bytes.len() < 40 || !bytes.starts_with(b"bplist00") {
        return false;
    }
    let trailer = &bytes[bytes.len() - 32..];
    let offset_size = usize::from(trailer[6]);
    let ref_size = usize::from(trailer[7]);
    if !matches!(offset_size, 1 | 2 | 4 | 8) || !matches!(ref_size, 1 | 2 | 4 | 8) {
        return false;
    }
    let Some(num_objects) = usize::try_from(u64::from_be_bytes([
        trailer[8], trailer[9], trailer[10], trailer[11], trailer[12], trailer[13], trailer[14],
        trailer[15],
    ]))
    .ok() else {
        return false;
    };
    let Some(top_object) = usize::try_from(u64::from_be_bytes([
        trailer[16], trailer[17], trailer[18], trailer[19], trailer[20], trailer[21], trailer[22],
        trailer[23],
    ]))
    .ok() else {
        return false;
    };
    let Some(offset_table) = usize::try_from(u64::from_be_bytes([
        trailer[24], trailer[25], trailer[26], trailer[27], trailer[28], trailer[29], trailer[30],
        trailer[31],
    ]))
    .ok() else {
        return false;
    };

    let Some(entries) = read_bplist_dict_entries(
        bytes,
        offset_table,
        offset_size,
        ref_size,
        num_objects,
        top_object,
    ) else {
        return false;
    };

    let mut short_ver: Option<String> = None;
    let mut bundle_ver: Option<String> = None;
    let mut display_name: Option<String> = None;
    let mut bundle_name: Option<String> = None;

    for (k_ref, v_ref) in entries {
        let Some(key) = read_bplist_string_obj(bytes, offset_table, offset_size, num_objects, k_ref)
        else {
            continue;
        };
        if let Some(val) =
            read_bplist_string_obj(bytes, offset_table, offset_size, num_objects, v_ref)
        {
            if let Some(re) = http_url_regex() {
                for m in re.find_iter(&val) {
                    api_routes.insert(m.as_str().to_string());
                }
            }
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                match key.as_str() {
                    "CFBundleDisplayName" => display_name = Some(trimmed.to_string()),
                    "CFBundleName" => bundle_name = Some(trimmed.to_string()),
                    "CFBundleIdentifier" => *bundle_id = Some(trimmed.to_string()),
                    "CFBundleShortVersionString" => short_ver = Some(trimmed.to_string()),
                    "CFBundleVersion" => bundle_ver = Some(trimmed.to_string()),
                    "CFBundleExecutable" => *executable = Some(trimmed.to_string()),
                    _ => {}
                }
            }
        } else if key == "CFBundleURLTypes"
            && let Some(url_type_refs) = read_bplist_array_refs(
                bytes,
                offset_table,
                offset_size,
                ref_size,
                num_objects,
                v_ref,
            )
        {
            for item_ref in url_type_refs {
                if let Some(sub_entries) = read_bplist_dict_entries(
                    bytes,
                    offset_table,
                    offset_size,
                    ref_size,
                    num_objects,
                    item_ref,
                ) {
                    for (sk_ref, sv_ref) in sub_entries {
                        if read_bplist_string_obj(
                            bytes,
                            offset_table,
                            offset_size,
                            num_objects,
                            sk_ref,
                        )
                        .as_deref()
                            == Some("CFBundleURLSchemes")
                            && let Some(scheme_refs) = read_bplist_array_refs(
                                bytes,
                                offset_table,
                                offset_size,
                                ref_size,
                                num_objects,
                                sv_ref,
                            )
                        {
                            for s_ref in scheme_refs {
                                if let Some(scheme) = read_bplist_string_obj(
                                    bytes,
                                    offset_table,
                                    offset_size,
                                    num_objects,
                                    s_ref,
                                ) {
                                    let s = scheme.trim();
                                    if !s.is_empty() {
                                        url_schemes.insert(s.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(n) = display_name.or(bundle_name) {
        *app_name = Some(n);
    }
    if let Some(v) = short_ver.or(bundle_ver) {
        *version = Some(v);
    }
    true
}

fn extract_bplist_macos_metadata(
    strings: &[String],
    app_name: &mut Option<String>,
    bundle_id: &mut Option<String>,
    version: &mut Option<String>,
    executable: &mut Option<String>,
    url_schemes: &mut BTreeSet<String>,
    api_routes: &mut BTreeSet<String>,
) {
    for (idx, s) in strings.iter().enumerate() {
        if let Some(re) = http_url_regex() {
            for m in re.find_iter(s) {
                api_routes.insert(m.as_str().to_string());
            }
        }
        let next = strings.get(idx + 1).map(|v| v.trim());
        match s.as_str() {
            "CFBundleDisplayName" | "CFBundleName" => {
                if let Some(v) = next
                    && !v.is_empty()
                    && !v.starts_with("CFBundle")
                {
                    *app_name = Some(v.to_string());
                }
            }
            "CFBundleIdentifier" => {
                if bundle_id.is_none()
                    && let Some(v) = next
                    && v.contains('.')
                    && !v.starts_with("CFBundle")
                {
                    *bundle_id = Some(v.to_string());
                }
            }
            "CFBundleShortVersionString" => {
                if let Some(v) = next
                    && !v.is_empty()
                    && !v.starts_with("CFBundle")
                {
                    *version = Some(v.to_string());
                }
            }
            "CFBundleVersion" => {
                if version.is_none()
                    && let Some(v) = next
                    && !v.is_empty()
                    && !v.starts_with("CFBundle")
                {
                    *version = Some(v.to_string());
                }
            }
            "CFBundleExecutable" => {
                if let Some(v) = next
                    && !v.is_empty()
                    && !v.starts_with("CFBundle")
                {
                    *executable = Some(v.to_string());
                }
            }
            "CFBundleURLSchemes" => {
                if let Some(v) = next
                    && !v.is_empty()
                    && v.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                    && !v.starts_with("CFBundle")
                {
                    url_schemes.insert(v.to_string());
                }
            }
            _ => {}
        }
    }
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn classify_desktop_method_effects(name: &str) -> (Effects, bool) {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("get")
        || lower.starts_with("list")
        || lower.starts_with("find")
        || lower.starts_with("read")
        || lower.starts_with("query")
        || lower.starts_with("ping")
        || lower.starts_with("count")
        || lower.starts_with("exists")
    {
        (Effects::ReadOnly, false)
    } else if lower.starts_with("delete")
        || lower.starts_with("remove")
        || lower.starts_with("destroy")
        || lower.starts_with("quit")
    {
        (Effects::Idempotent, true)
    } else if lower.starts_with("set") || lower.starts_with("update") || lower.starts_with("close")
    {
        (Effects::Idempotent, false)
    } else {
        (Effects::NonIdempotent, false)
    }
}

fn dbus_sig_to_param_type(sig: &str) -> String {
    match sig.chars().next() {
        Some('y' | 'n' | 'q' | 'i' | 'u' | 'x' | 't') => "integer".to_string(),
        Some('d') => "number".to_string(),
        Some('b') => "boolean".to_string(),
        Some('a') => "string[]".to_string(),
        _ => "string".to_string(),
    }
}

fn dbus_sig_to_output_field(name: &str, sig: &str) -> OutputField {
    match sig.chars().next() {
        Some('y' | 'n' | 'q' | 'i' | 'u' | 'x' | 't') => OutputField {
            name: name.to_string(),
            field_type: FieldType::Integer,
            nullable: false,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        },
        Some('d') => OutputField {
            name: name.to_string(),
            field_type: FieldType::Number,
            nullable: false,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        },
        Some('b') => OutputField {
            name: name.to_string(),
            field_type: FieldType::Boolean,
            nullable: false,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        },
        Some('a') => OutputField {
            name: name.to_string(),
            field_type: FieldType::Array,
            nullable: false,
            enum_values: Vec::new(),
            items: Some(Box::new(FieldItems {
                field_type: FieldType::String,
                fields: None,
            })),
            fields: None,
        },
        _ => OutputField {
            name: name.to_string(),
            field_type: FieldType::String,
            nullable: false,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        },
    }
}

fn map_sdef_type(ty: &str) -> String {
    match ty.to_ascii_lowercase().as_str() {
        "integer" | "number" => "integer".to_string(),
        "real" | "double" => "number".to_string(),
        "boolean" => "boolean".to_string(),
        _ => "string".to_string(),
    }
}

fn map_sdef_field_type(ty: &str) -> FieldType {
    match ty.to_ascii_lowercase().as_str() {
        "integer" | "number" => FieldType::Integer,
        "real" | "double" => FieldType::Number,
        "boolean" => FieldType::Boolean,
        _ => FieldType::String,
    }
}

fn extract_xml_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let pat = format!(r"<{}\b([^>]*)>", regex::escape(tag));
    let re = Regex::new(&pat).ok()?;
    let cap = re.captures(xml)?;
    attr_value(cap.get(1)?.as_str(), attr)
}

fn attr_value(attrs: &str, name: &str) -> Option<String> {
    let pat = format!(r#"\b{}\s*=\s*["']([^"']*)["']"#, regex::escape(name));
    let re = Regex::new(&pat).ok()?;
    let cap = re.captures(attrs)?;
    let val = cap.get(1)?.as_str().trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Inspects raw bytes of a persisted desktop project/data file (SQLite 3, JSON, TOML, XML/Plist)
/// and returns its detected format, top-level keys/metadata, and suggested read/write CLI commands.
pub fn inspect_persisted_format_bytes(
    filename: &str,
    bytes: &[u8],
) -> Result<PersistedFormatReport, ToolError> {
    if bytes.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("persisted file '{filename}' is empty"),
        ));
    }

    // 1. SQLite 3 binary header ("SQLite format 3\0" + 2-byte big-endian page size at offset 16)
    if bytes.starts_with(b"SQLite format 3\0") {
        let page_size: u32 = if bytes.len() >= 18 {
            let raw = u16::from_be_bytes([bytes[16], bytes[17]]);
            if raw == 1 { 65_536 } else { u32::from(raw) }
        } else {
            0
        };
        let mut root_keys = vec![format!("page_size:{page_size}")];
        let mut tables = BTreeSet::new();
        let lossy = String::from_utf8_lossy(bytes);
        if let Ok(re) = Regex::new(r#"(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["'`\[]?([A-Za-z_][A-Za-z0-9_]*)["'`\]]?"#) {
            for cap in re.captures_iter(&lossy) {
                if let Some(m) = cap.get(1) {
                    tables.insert(m.as_str().to_string());
                }
            }
        }
        for t in tables {
            root_keys.push(format!("table:{t}"));
        }
        return Ok(PersistedFormatReport {
            format: "sqlite3".to_string(),
            root_keys,
            suggested_commands: vec![
                format!("sqlite3 {filename} \".tables\""),
                format!("sqlite3 {filename} \".schema\""),
                format!("sqlite3 -json {filename} \"SELECT * FROM <table> LIMIT 50;\""),
                format!("sqlite3 {filename} \"BEGIN; -- apply write mutation; COMMIT;\""),
            ],
        });
    }

    // 2. Apple binary plist ("bplist00")
    if bytes.starts_with(b"bplist00") {
        let strings = crate::mobile::parse_bplist00_strings(bytes)?;
        let unique: BTreeSet<String> = strings.into_iter().collect();
        return Ok(PersistedFormatReport {
            format: "plist-binary".to_string(),
            root_keys: unique.into_iter().collect(),
            suggested_commands: vec![
                format!("plutil -convert xml1 -o - {filename}"),
                format!("plutil -p {filename}"),
                format!("plutil -replace <key> -string <value> {filename}"),
            ],
        });
    }

    let text = std::str::from_utf8(bytes).map_err(|_| {
        ToolError::new(
            ErrorKind::Usage,
            format!("'{filename}' is an unrecognized binary format"),
        )
        .with_hint("Supported persisted formats: SQLite 3, binary/XML Plist, JSON, TOML, and XML")
    })?;
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    let lower_name = filename.to_ascii_lowercase();

    // 3. JSON
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        let mut keys = BTreeSet::new();
        match &val {
            serde_json::Value::Object(map) => {
                for k in map.keys() {
                    keys.insert(k.clone());
                }
            }
            serde_json::Value::Array(arr) => {
                if let Some(serde_json::Value::Object(map)) = arr.first() {
                    for k in map.keys() {
                        keys.insert(k.clone());
                    }
                } else {
                    keys.insert("[]".to_string());
                }
            }
            _ => {}
        }
        return Ok(PersistedFormatReport {
            format: "json".to_string(),
            root_keys: keys.into_iter().collect(),
            suggested_commands: vec![
                format!("jq 'keys' {filename}"),
                format!("jq '.' {filename}"),
                format!("jq '.<key> = <value>' {filename} > {filename}.tmp && mv {filename}.tmp {filename}"),
            ],
        });
    }

    // 4. XML / XML Plist
    if trimmed.starts_with("<?xml")
        || trimmed.starts_with("<plist")
        || (trimmed.starts_with('<') && trimmed.ends_with('>'))
    {
        let is_plist = lower_name.ends_with(".plist") || trimmed.contains("<plist");
        let mut keys = BTreeSet::new();
        if is_plist {
            if let Ok(re) = Regex::new(r"(?s)<key>\s*([^<]+?)\s*</key>") {
                for cap in re.captures_iter(trimmed) {
                    if let Some(m) = cap.get(1) {
                        keys.insert(m.as_str().trim().to_string());
                    }
                }
            }
            return Ok(PersistedFormatReport {
                format: "plist-xml".to_string(),
                root_keys: keys.into_iter().collect(),
                suggested_commands: vec![
                    format!("plutil -lint {filename}"),
                    format!("plutil -extract <key> raw -o - {filename}"),
                    format!("plutil -replace <key> -string <value> {filename}"),
                ],
            });
        }

        if let Ok(re) = Regex::new(r"<([A-Za-z_][A-Za-z0-9_.:-]*)\b") {
            for cap in re.captures_iter(trimmed) {
                if let Some(m) = cap.get(1) {
                    keys.insert(m.as_str().to_string());
                }
            }
        }
        return Ok(PersistedFormatReport {
            format: "xml".to_string(),
            root_keys: keys.into_iter().collect(),
            suggested_commands: vec![
                format!("xmllint --format {filename}"),
                format!("xmllint --xpath '/*' {filename}"),
                format!("xmlstarlet ed -L -u '//<node>' -v '<value>' {filename}"),
            ],
        });
    }

    // 5. TOML
    let toml_keys = extract_toml_root_keys(trimmed);
    if lower_name.ends_with(".toml") || !toml_keys.is_empty() {
        return Ok(PersistedFormatReport {
            format: "toml".to_string(),
            root_keys: toml_keys,
            suggested_commands: vec![
                format!("taplo get -f {filename} <key>"),
                format!("python3 -c \"import tomllib, json; print(json.dumps(tomllib.load(open('{filename}', 'rb')), indent=2))\""),
                format!("taplo fmt {filename}"),
            ],
        });
    }

    Err(ToolError::new(
        ErrorKind::Usage,
        format!("unrecognized persisted project format for '{filename}'"),
    )
    .with_hint("Supported persisted formats: SQLite 3, JSON, TOML, XML, and Apple Plist"))
}

fn extract_toml_root_keys(text: &str) -> Vec<String> {
    let mut keys = BTreeSet::new();
    let mut in_table = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line.trim_matches(|c| c == '[' || c == ']').trim();
            if !section.is_empty() {
                if let Some(root) = section.split('.').next() {
                    let clean = root.trim().trim_matches('"').trim_matches('\'');
                    if !clean.is_empty() {
                        keys.insert(clean.to_string());
                    }
                }
                in_table = true;
            }
            continue;
        }
        if !in_table
            && let Some((lhs, _)) = line.split_once('=')
        {
            let k = lhs.trim().trim_matches('"').trim_matches('\'');
            if !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
                && let Some(root) = k.split('.').next()
            {
                keys.insert(root.to_string());
            }
        }
    }
    keys.into_iter().collect()
}

/// Invokes `gdbus` or `dbus-send` (if installed and connected to a D-Bus session bus) to fetch
/// `org.freedesktop.DBus.Introspectable.Introspect` XML for the given `service` and `object_path`.
pub fn introspect_live_dbus(service: &str, object_path: &str) -> Result<String, ToolError> {
    if service.trim().is_empty() || !object_path.starts_with('/') {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("invalid D-Bus target: service='{service}', object_path='{object_path}'"),
        )
        .with_hint("Provide a valid D-Bus bus name (e.g. 'org.freedesktop.Notifications') and object path starting with '/'"));
    }

    let mut errors = Vec::new();

    match std::process::Command::new("gdbus")
        .args([
            "introspect",
            "--session",
            "--dest",
            service,
            "--object-path",
            object_path,
            "--xml",
        ])
        .output()
    {
        Ok(out) if out.status.success() => {
            let xml = String::from_utf8_lossy(&out.stdout).into_owned();
            if xml.contains("<node") {
                return Ok(xml);
            }
            errors.push("gdbus returned empty or non-XML introspection output".to_string());
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            errors.push(format!("gdbus failed: {stderr}"));
        }
        Err(e) => {
            errors.push(format!("gdbus unavailable: {e}"));
        }
    }

    match std::process::Command::new("dbus-send")
        .args([
            "--session",
            &format!("--dest={service}"),
            "--type=method_call",
            "--print-reply=literal",
            object_path,
            "org.freedesktop.DBus.Introspectable.Introspect",
        ])
        .output()
    {
        Ok(out) if out.status.success() => {
            let xml = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if xml.contains("<node") {
                return Ok(xml);
            }
            errors.push("dbus-send returned empty or non-XML introspection output".to_string());
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            errors.push(format!("dbus-send failed: {stderr}"));
        }
        Err(e) => {
            errors.push(format!("dbus-send unavailable: {e}"));
        }
    }

    Err(ToolError::new(
        ErrorKind::NotFound,
        format!(
            "unable to introspect live D-Bus service '{service}' at '{object_path}': {}",
            errors.join("; ")
        ),
    )
    .with_hint(
        "Ensure 'gdbus' or 'dbus-send' is installed and DBUS_SESSION_BUS_ADDRESS is active, or export the introspection XML offline and pass it to synthesize_from_dbus_xml",
    ))
}

// ---------------------------------------------------------------------------
// Tauri v1/v2 IPC (`#[tauri::command]`) & Embedded Frontend Recovery
// ---------------------------------------------------------------------------

fn tauri_cmd_symbol_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"__cmd__([A-Za-z][A-Za-z0-9_]{1,95})").ok())
        .as_ref()
}

fn tauri_explicit_invoke_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:__TAURI__(?:\.(?:core|tauri))?|__TAURI_INTERNALS__)\s*\.\s*invoke\s*\(\s*["'`]([A-Za-z_][A-Za-z0-9_.:|-]{1,63})["'`]"#,
        )
        .ok()
    })
    .as_ref()
}

fn tauri_bare_invoke_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\binvoke\s*\(\s*["'`]([A-Za-z_][A-Za-z0-9_.:|-]{1,63})["'`]"#).ok()
    })
    .as_ref()
}

fn tauri_ipc_url_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:ipc://localhost|https?://ipc\.localhost)/([A-Za-z_][A-Za-z0-9_.:|-]{1,63})"#,
        )
        .ok()
    })
    .as_ref()
}

fn has_tauri_marker(text: &str) -> bool {
    text.contains("__TAURI__")
        || text.contains("__TAURI_INTERNALS__")
        || text.contains("tauri://")
        || text.contains("ipc://localhost")
        || text.contains("ipc.localhost")
        || text.contains("tauri::ipc")
        || text.contains("tauri_plugin_")
        || text.contains("tauri_runtime")
        || text.contains("__cmd__")
        || text.contains("@tauri-apps/")
}

/// Strips a Rust legacy symbol mangling hash suffix (`17h<16 lowercase hex>E`) if present.
fn strip_rust_legacy_symbol_hash(ident: &str) -> &str {
    let bytes = ident.as_bytes();
    if bytes.len() > 20
        && bytes[bytes.len() - 1] == b'E'
        && bytes[bytes.len() - 20..bytes.len() - 17] == *b"17h"
        && bytes[bytes.len() - 17..bytes.len() - 1]
            .iter()
            .all(u8::is_ascii_hexdigit)
    {
        return &ident[..bytes.len() - 20];
    }
    ident
}

fn is_valid_tauri_command(cmd: &str) -> bool {
    if cmd.len() < 2 || cmd.len() > 64 {
        return false;
    }
    if cmd.contains("..") || cmd.starts_with("http") || cmd.starts_with("__") {
        return false;
    }
    if cmd.chars().all(|c| c.is_ascii_digit() || c == '_') {
        return false;
    }
    cmd.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '|' | '.'))
}

fn scan_tauri_text(text: &str, assume_tauri: bool, commands: &mut BTreeSet<String>) -> bool {
    let marker = assume_tauri || has_tauri_marker(text);

    if let Some(re) = tauri_cmd_symbol_regex() {
        for cap in re.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                let cleaned = strip_rust_legacy_symbol_hash(m.as_str()).trim_end_matches('_');
                if is_valid_tauri_command(cleaned) {
                    commands.insert(cleaned.to_string());
                }
            }
        }
    }

    if let Some(re) = tauri_explicit_invoke_regex() {
        for cap in re.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                let cmd = m.as_str().trim();
                if is_valid_tauri_command(cmd) {
                    commands.insert(cmd.to_string());
                }
            }
        }
    }

    if let Some(re) = tauri_ipc_url_regex() {
        for cap in re.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                let cmd = m.as_str().trim();
                if is_valid_tauri_command(cmd) {
                    commands.insert(cmd.to_string());
                }
            }
        }
    }

    if marker && let Some(re) = tauri_bare_invoke_regex() {
        for cap in re.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                let cmd = m.as_str().trim();
                if is_valid_tauri_command(cmd) {
                    commands.insert(cmd.to_string());
                }
            }
        }
    }

    marker
}

#[inline]
fn has_tauri_marker_bytes(bytes: &[u8]) -> bool {
    for pos in memchr::memchr_iter(b'U', bytes) {
        if pos >= 4 {
            let rest = &bytes[pos - 4..];
            if rest.starts_with(b"__TAURI__") || rest.starts_with(b"__TAURI_INTERNALS__") {
                return true;
            }
        }
    }
    has_tauri_low_marker_bytes(bytes)
}

static TAURI_RUN_AC: std::sync::LazyLock<Option<aho_corasick::AhoCorasick>> =
    std::sync::LazyLock::new(|| {
        aho_corasick::AhoCorasick::new([
            b"__cmd__".as_slice(),
            b"__TAURI__".as_slice(),
            b"__TAURI_INTERNALS__".as_slice(),
            b"ipc://localhost".as_slice(),
            b"ipc.localhost".as_slice(),
            b"tauri://".as_slice(),
            b"tauri::ipc".as_slice(),
            b"tauri_plugin_".as_slice(),
            b"tauri_runtime".as_slice(),
            b"@tauri-apps/".as_slice(),
            b"invoke(".as_slice(),
            b"invoke (".as_slice(),
        ])
        .ok()
    });

#[inline]
fn is_tauri_run_byte(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t')
}

fn scan_tauri_bytes(bytes: &[u8], commands: &mut BTreeSet<String>) -> bool {
    scan_tauri_bytes_inner(bytes, false, false, commands)
}

fn scan_tauri_bytes_with_marker(
    bytes: &[u8],
    assume_tauri: bool,
    commands: &mut BTreeSet<String>,
) -> bool {
    scan_tauri_bytes_inner(bytes, assume_tauri, assume_tauri, commands)
}

fn scan_tauri_bytes_inner(
    bytes: &[u8],
    assume_tauri: bool,
    skip_prefilter: bool,
    commands: &mut BTreeSet<String>,
) -> bool {
    if !skip_prefilter && !has_tauri_marker_bytes(bytes) {
        return false;
    }
    let mut found_marker = assume_tauri;
    let mut deferred_runs: Vec<&str> = Vec::new();
    let len = bytes.len();

    if let Some(ac) = TAURI_RUN_AC.as_ref() {
        let mut pos = 0usize;
        while pos < len {
            let Some(m) = ac.find(&bytes[pos..]) else {
                break;
            };
            let mut start = pos + m.start();
            while start > 0 && is_tauri_run_byte(bytes[start - 1]) {
                start -= 1;
            }
            let mut end = pos + m.end();
            while end < len && is_tauri_run_byte(bytes[end]) {
                end += 1;
            }
            pos = end;

            if end - start >= 6
                && let Ok(run) = std::str::from_utf8(&bytes[start..end])
            {
                if has_tauri_marker(run) {
                    found_marker = true;
                }
                if run.contains("__cmd__")
                    || run.contains("__TAURI__")
                    || run.contains("__TAURI_INTERNALS__")
                    || run.contains("ipc://localhost")
                    || run.contains("ipc.localhost")
                {
                    scan_tauri_text(run, found_marker, commands);
                } else if run.contains("invoke(") || run.contains("invoke (") {
                    if found_marker {
                        scan_tauri_text(run, true, commands);
                    } else if deferred_runs.len() < 1024 {
                        deferred_runs.push(run);
                    }
                }
            }
        }
    }

    if found_marker {
        for run in deferred_runs {
            scan_tauri_text(run, true, commands);
        }
    }

    found_marker
}

static EMBEDDED_STREAM_MAGIC_AC: std::sync::LazyLock<Option<aho_corasick::AhoCorasick>> =
    std::sync::LazyLock::new(|| {
        aho_corasick::AhoCorasick::new([
            b"\x1f\x8b\x08".as_slice(),
            b"\x78\x9c".as_slice(),
            b"\x78\xda".as_slice(),
            b"\x28\xb5\x2f\xfd".as_slice(),
            b"\xfd\x37\x7a\x58\x5a\x00".as_slice(),
        ])
        .ok()
    });

/// Bounded scan for embedded gzip (`\x1f\x8b\x08`) and zlib (`\x78\x9c`/`\x78\xda`) streams inside
/// a binary or container image (SquashFS, UDIF DMG, Tauri embedded frontend).
fn scan_embedded_compressed_streams<F>(bytes: &[u8], max_total_bytes: usize, mut on_chunk: F) -> usize
where
    F: FnMut(&[u8]),
{
    let scan_len = bytes.len().min(MAX_EMBEDDED_CONTAINER_SCAN_BYTES);
    let slice = &bytes[..scan_len];
    let Some(magic_ac) = EMBEDDED_STREAM_MAGIC_AC.as_ref() else {
        return 0;
    };
    let mut idx = 0usize;
    let mut total_decompressed = 0usize;
    let mut streams_found = 0usize;
    let mut attempts = 0usize;

    while idx + 2 < slice.len() {
        if total_decompressed >= max_total_bytes
            || streams_found >= MAX_EMBEDDED_STREAMS
            || attempts >= MAX_EMBEDDED_SCAN_ATTEMPTS
        {
            break;
        }

        let Some(m) = magic_ac.find(&slice[idx..]) else {
            break;
        };
        idx += m.start();
        if idx + 2 >= slice.len() {
            break;
        }
        let pat = m.pattern().as_usize();
        let is_gzip = pat == 0;
        let is_zstd = pat == 3;
        let is_xz = pat == 4;

        attempts += 1;
        let cap = (max_total_bytes - total_decompressed).min(MAX_EMBEDDED_STREAM_DECOMPRESSED_BYTES);
        let limit = (cap as u64).saturating_add(1);
        let mut slice_ref: &[u8] = &slice[idx..];
        let start_len = slice_ref.len();
        let mut out = Vec::new();
        let (ok, consumed) = if is_gzip {
            let mut dec = flate2::bufread::GzDecoder::new(&mut slice_ref);
            let res = dec.by_ref().take(limit).read_to_end(&mut out);
            (res.is_ok(), start_len.saturating_sub(slice_ref.len()))
        } else if is_zstd {
            match ruzstd::decoding::StreamingDecoder::new(&mut slice_ref) {
                Ok(dec) => {
                    let res = dec.take(limit).read_to_end(&mut out);
                    (res.is_ok(), start_len.saturating_sub(slice_ref.len()))
                }
                Err(_) => (false, 0),
            }
        } else if is_xz {
            let dec = lzma_rust2::XzReader::new(&mut slice_ref, false);
            let res = dec.take(limit).read_to_end(&mut out);
            (res.is_ok(), start_len.saturating_sub(slice_ref.len()))
        } else {
            let mut dec = flate2::bufread::ZlibDecoder::new(&mut slice_ref);
            let res = dec.by_ref().take(limit).read_to_end(&mut out);
            let used = usize::try_from(dec.total_in())
                .unwrap_or_else(|_| start_len.saturating_sub(slice_ref.len()));
            (res.is_ok(), used)
        };

        if ok && out.len() >= 16 && out.len() <= cap {
            total_decompressed = total_decompressed.saturating_add(out.len());
            streams_found += 1;
            on_chunk(&out);
            idx = idx.saturating_add(consumed.max(2));
        } else {
            idx += 1;
        }
    }

    streams_found
}

fn enforce_package_policy(format: &str, policy: PolicyMode) -> Result<(), ToolError> {
    if policy == PolicyMode::CleanRoom {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            format!("inspecting '{format}' artifacts is refused in clean-room mode"),
        )
        .with_hint(
            "Only inspect software packages you own or are authorized to examine; pass --policy authorized-deep",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Debian `.deb` (`ar` + `data.tar*` / `control.tar*`) Inspection & Synthesis
// ---------------------------------------------------------------------------

/// Inspects a Debian `.deb` package (`!<arch>\n` Unix `ar` archive) under `AuthorizedDeep` policy.
///
/// Parses the `ar` member headers with 2-byte alignment, decompresses `data.tar.gz` (or reads raw
/// `data.tar`), and scans embedded ELF binaries, Electron `app.asar`, JVM `.jar`, and Tauri IPC
/// payloads. Gracefully handles `data.tar.xz` / `data.tar.zst` via `control.tar*` metadata and
/// bounded raw payload fallback.
pub fn inspect_deb_bytes(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<NativeBinaryReport, ToolError> {
    enforce_package_policy("deb-package", policy)?;

    if bytes.len() < 8 || &bytes[0..8] != b"!<arch>\n" {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is not a valid Debian .deb (ar) archive"),
        )
        .with_hint("Provide a valid Debian .deb package starting with '!<arch>\\n'"));
    }

    let mut data_gz: Option<&[u8]> = None;
    let mut data_zst: Option<&[u8]> = None;
    let mut data_xz: Option<&[u8]> = None;
    let mut data_bz2: Option<&[u8]> = None;
    let mut data_raw: Option<&[u8]> = None;
    let mut data_unsupported: Option<(String, &[u8])> = None;
    let mut control_gz: Option<&[u8]> = None;
    let mut control_raw: Option<&[u8]> = None;

    let mut pos = 8usize;
    let mut member_count = 0usize;
    while pos + 60 <= bytes.len() && member_count < 64 {
        let header = &bytes[pos..pos + 60];
        if &header[58..60] != b"`\n" {
            break;
        }
        let raw_name = String::from_utf8_lossy(&header[0..16]);
        let name = raw_name.trim().trim_end_matches('/');
        let size_str = String::from_utf8_lossy(&header[48..58]);
        let Some(size) = size_str.trim().parse::<usize>().ok() else {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("'{source_name}' contains a malformed ar member size for '{name}'"),
            ));
        };
        let Some(data_start) = pos.checked_add(60) else {
            break;
        };
        let Some(data_end) = data_start.checked_add(size) else {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("'{source_name}' ar member '{name}' size overflows archive bounds"),
            ));
        };
        let Some(member_bytes) = bytes.get(data_start..data_end) else {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("'{source_name}' has truncated ar member '{name}'"),
            ));
        };

        let lower = name.to_ascii_lowercase();
        if lower == "data.tar.gz" {
            data_gz = Some(member_bytes);
        } else if lower == "data.tar.zst" {
            data_zst = Some(member_bytes);
        } else if lower == "data.tar.xz" {
            data_xz = Some(member_bytes);
        } else if lower == "data.tar.bz2" {
            data_bz2 = Some(member_bytes);
        } else if lower == "data.tar" {
            data_raw = Some(member_bytes);
        } else if lower.starts_with("data.tar.") {
            data_unsupported = Some((name.to_string(), member_bytes));
        } else if lower == "control.tar.gz" {
            control_gz = Some(member_bytes);
        } else if lower == "control.tar" {
            control_raw = Some(member_bytes);
        }

        // `ar` members are padded to 2-byte alignment.
        let padded_end = if size % 2 == 1 {
            data_end.saturating_add(1)
        } else {
            data_end
        };
        pos = padded_end;
        member_count += 1;
    }

    let mut origins = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut tauri_commands = BTreeSet::new();
    let mut ipc_channels = BTreeSet::new();
    let mut auth_detected = AuthFlow::None;

    if let Some(ctrl) = control_gz {
        extract_deb_control_origins(&mut GzDecoder::new(ctrl), &mut origins);
    } else if let Some(ctrl) = control_raw {
        let mut cursor = std::io::Cursor::new(ctrl);
        extract_deb_control_origins(&mut cursor, &mut origins);
    }

    let tar_result = if let Some(gz_bytes) = data_gz {
        Some(scan_tar_gz_archive(source_name, gz_bytes, policy))
    } else if let Some(zst_bytes) = data_zst {
        Some(scan_tar_zst_archive(source_name, zst_bytes, policy))
    } else if let Some(xz_bytes) = data_xz {
        Some(scan_tar_xz_archive(source_name, xz_bytes, policy))
    } else if let Some(bz2_bytes) = data_bz2 {
        Some(scan_tar_bz2_archive(source_name, bz2_bytes, policy))
    } else if let Some(raw_bytes) = data_raw {
        let mut cursor = std::io::Cursor::new(raw_bytes);
        Some(scan_tar_reader(source_name, &mut cursor, policy))
    } else {
        None
    };

    if let Some(res) = tar_result {
        match res? {
            TarScanResult::Generic {
                report,
                asar_report,
                native_report,
            } => {
                if let Some(nat) = native_report {
                    origins.extend(nat.origins);
                    endpoints.extend(nat.endpoints);
                    tauri_commands.extend(nat.tauri_commands);
                    ipc_channels.extend(nat.ipc_channels);
                    if auth_detected == AuthFlow::None && nat.auth_detected != AuthFlow::None {
                        auth_detected = nat.auth_detected;
                    }
                }
                if let Some(asar) = asar_report {
                    ipc_channels.extend(asar.ipc_channels);
                    for route in &asar.api_routes {
                        if let Some(norm) = normalize_desktop_api_route(route) {
                            endpoints.insert(norm);
                        }
                    }
                    origins.extend(extract_clean_desktop_origins(&asar.api_routes));
                }
                tauri_commands.extend(report.tauri_commands);
                ipc_channels.extend(report.ipc_channels);
            }
            TarScanResult::MacosBundle(parts) => {
                let rep = inspect_macos_bundle_parts(source_name, &parts, policy);
                origins.extend(extract_clean_desktop_origins(&rep.api_routes));
                for route in &rep.api_routes {
                    if route.starts_with('/') {
                        endpoints.insert(route.clone());
                    }
                }
                tauri_commands.extend(rep.tauri_commands);
                ipc_channels.extend(rep.ipc_channels);
                auth_detected = rep.auth_detected;
            }
        }
    } else if let Some((member_name, raw_payload)) = data_unsupported {
        // Unsupported compression (e.g. `.xz` / `.zst` without extra crate deps): perform bounded
        // best-effort scan of raw/embedded streams, and return a clear error if nothing recovered.
        let mut auth_hints = BTreeSet::new();
        let cap_slice = &raw_payload[..raw_payload.len().min(MAX_EMBEDDED_CONTAINER_SCAN_BYTES)];
        scan_printable_ascii_bytes(cap_slice, &mut origins, &mut endpoints, &mut auth_hints);
        scan_tauri_bytes(cap_slice, &mut tauri_commands);
        if endpoints.is_empty() && tauri_commands.is_empty() && ipc_channels.is_empty() {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!(
                    "'{source_name}' uses '{member_name}' compression which is not supported in zero-dependency mode"
                ),
            )
            .with_hint(
                "Extract the .deb package with `dpkg-deb -x <file.deb> <dir>` and inspect the extracted binary or app.asar directly",
            ));
        }
        let origins_vec: Vec<String> = origins.iter().take(32).cloned().collect();
        let endpoints_vec: Vec<String> = endpoints.iter().take(MAX_NATIVE_BINARY_ENDPOINTS).cloned().collect();
        let base_url = select_native_base_url(source_name, source_name, &origins_vec);
        auth_detected = infer_native_auth_flow(
            source_name,
            &base_url,
            &auth_hints,
            &endpoints_vec,
            &origins_vec,
        );
    } else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' does not contain a data.tar* payload member"),
        ));
    }

    Ok(NativeBinaryReport {
        format: "deb".to_string(),
        origins: origins.into_iter().take(32).collect(),
        endpoints: endpoints
            .into_iter()
            .take(MAX_NATIVE_BINARY_ENDPOINTS)
            .collect(),
        auth_detected,
        tauri_commands: tauri_commands.into_iter().take(MAX_TAURI_COMMANDS).collect(),
        ipc_channels: ipc_channels.into_iter().take(MAX_TAURI_COMMANDS).collect(),
    })
}

fn extract_deb_control_origins<R: Read>(reader: &mut R, origins: &mut BTreeSet<String>) {
    let mut header = [0u8; 512];
    let mut total_read = 0usize;
    for _ in 0..32 {
        if total_read >= 256 * 1024 {
            break;
        }
        let Ok(true) = read_tar_block(reader, &mut header) else {
            break;
        };
        total_read += 512;
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let Some(size) = parse_tar_size(&header[124..136]) else {
            break;
        };
        let name = normalize_zip_entry_name(&parse_ustar_name(&header));
        let is_control = name == "control" || name.ends_with("/control");
        if is_control && let Ok(sz) = usize::try_from(size) && sz <= 64 * 1024 {
            let mut buf = vec![0u8; sz];
            if read_exact_tar_payload(reader, &mut buf).unwrap_or(false) {
                let text = String::from_utf8_lossy(&buf);
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix("Homepage:") {
                        let url_str = rest.trim();
                        if let Ok(u) = url::Url::parse(url_str)
                            && let Some(host) = u.host_str()
                            && is_clean_native_binary_host(host)
                        {
                            let mut origin = format!("{}://{host}", u.scheme());
                            if let Some(port) = u.port() {
                                origin.push_str(&format!(":{port}"));
                            }
                            origins.insert(origin);
                        }
                    }
                }
            }
            break;
        }
        if size > 0 && !skip_tar_bytes(reader, size, &mut total_read).unwrap_or(false) {
            break;
        }
        let pad = (512 - (size % 512)) % 512;
        if pad > 0 && !skip_tar_bytes(reader, pad, &mut total_read).unwrap_or(false) {
            break;
        }
    }
}

/// Synthesizes a deterministic [`TargetSpec`] (`TargetKind::Desktop`) and [`EvidenceLedger`]
/// from a Debian `.deb` package under `AuthorizedDeep` policy.
pub fn synthesize_from_deb_bytes(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let report = inspect_deb_bytes(source_name, bytes, policy)?;
    synthesize_from_native_report(cli_name, source_name, &report, policy)
}

// ---------------------------------------------------------------------------
// RPM `.rpm` (RPM Lead + Headers + Gzip/Raw SVR4 `newc` CPIO) Inspection & Synthesis
// ---------------------------------------------------------------------------

/// Inspects an RPM `.rpm` package under `AuthorizedDeep` policy.
///
/// Validates the 96-byte RPM lead (`\xed\xab\xee\xdb`), skips the 8-byte-aligned signature header
/// and main header (`\x8e\xad\xe8\x01`), decompresses gzip CPIO payloads (or reads raw `newc`
/// CPIO `070701`/`070702`), and scans embedded ELF/ASAR/JAR/Tauri payloads.
pub fn inspect_rpm_bytes(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<NativeBinaryReport, ToolError> {
    enforce_package_policy("rpm-package", policy)?;

    if bytes.len() < 96 || &bytes[0..4] != b"\xed\xab\xee\xdb" {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is not a valid RPM package (missing 0xEDABEEDB lead magic)"),
        ));
    }

    // 1. Skip signature header at offset 96 (padded to 8-byte boundary).
    let sig_end = skip_rpm_header(source_name, bytes, 96, true)?;
    // 2. Skip main header (no trailing alignment padding) and extract file table for 07070X stripped CPIO.
    let payload_offset = skip_rpm_header(source_name, bytes, sig_end, false)?;
    let rpm_files = parse_rpm_file_table(bytes, sig_end);

    let Some(payload) = bytes.get(payload_offset..) else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' has no payload after RPM headers"),
        ));
    };

    if payload.len() >= 2 && payload[0] == 0x1f && payload[1] == 0x8b {
        let mut gz = GzDecoder::new(payload);
        scan_newc_cpio_reader(source_name, &mut gz, &rpm_files, policy)
    } else if payload.len() >= 4 && payload[0..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        let mut dec = ruzstd::decoding::StreamingDecoder::new(payload).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!("'{source_name}' has invalid zstd RPM payload: {e}"),
            )
        })?;
        scan_newc_cpio_reader(source_name, &mut dec, &rpm_files, policy)
    } else if payload.len() >= 6 && payload[0..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
        let mut dec = lzma_rust2::XzReader::new(payload, true);
        scan_newc_cpio_reader(source_name, &mut dec, &rpm_files, policy)
    } else if payload.len() >= 3 && &payload[0..3] == b"BZh" {
        let mut dec = bzip2_rs::DecoderReader::new(payload);
        scan_newc_cpio_reader(source_name, &mut dec, &rpm_files, policy)
    } else if payload.len() >= 6
        && (&payload[0..6] == b"070701"
            || &payload[0..6] == b"070702"
            || &payload[0..6] == b"07070X")
    {
        let mut cursor = std::io::Cursor::new(payload);
        scan_newc_cpio_reader(source_name, &mut cursor, &rpm_files, policy)
    } else {
        Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "'{source_name}' uses an unsupported RPM payload compression (expected gzip, zstd, xz, bzip2, or uncompressed newc CPIO)"
            ),
        )
        .with_hint(
            "Extract the RPM with `rpm2cpio <file.rpm> | cpio -idmv` and inspect the extracted binary directly",
        ))
    }
}

fn scan_tar_zst_archive(
    source_name: &str,
    zst_bytes: &[u8],
    policy: PolicyMode,
) -> Result<TarScanResult, ToolError> {
    let mut dec = ruzstd::decoding::StreamingDecoder::new(zst_bytes).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("failed to decode zstd tar archive '{source_name}': {e}"),
        )
    })?;
    scan_tar_reader(source_name, &mut dec, policy)
}

fn scan_tar_xz_archive(
    source_name: &str,
    xz_bytes: &[u8],
    policy: PolicyMode,
) -> Result<TarScanResult, ToolError> {
    let mut dec = lzma_rust2::XzReader::new(xz_bytes, true);
    scan_tar_reader(source_name, &mut dec, policy)
}

fn scan_tar_bz2_archive(
    source_name: &str,
    bz2_bytes: &[u8],
    policy: PolicyMode,
) -> Result<TarScanResult, ToolError> {
    let mut dec = bzip2_rs::DecoderReader::new(bz2_bytes);
    scan_tar_reader(source_name, &mut dec, policy)
}

/// Decompresses a standalone bzip2 (`.bz2`), xz (`.xz`), or zstd (`.zst`) binary stream
/// bounded to `MAX_MACOS_ZIP_BINARY_BYTES` so compressed release binaries (e.g. `restic_*.bz2`)
/// can be inspected directly as native ELF/PE/Mach-O executables.
pub fn maybe_decompress_single_stream(
    source_name: &str,
    bytes: &[u8],
) -> Result<Option<Vec<u8>>, ToolError> {
    use std::io::Read as _;
    let max_bytes = MAX_MACOS_ZIP_BINARY_BYTES;
    if bytes.len() >= 3 && &bytes[0..3] == b"BZh" {
        let mut dec = bzip2_rs::DecoderReader::new(bytes).take((max_bytes as u64).saturating_add(1));
        let mut out = Vec::new();
        dec.read_to_end(&mut out).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!("failed to decompress bzip2 stream '{source_name}': {e}"),
            )
        })?;
        if out.len() > max_bytes {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("decompressed bzip2 stream '{source_name}' exceeds {max_bytes} bytes"),
            ));
        }
        return Ok(Some(out));
    }
    if bytes.len() >= 6 && bytes[0..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
        let mut dec = lzma_rust2::XzReader::new(bytes, true).take((max_bytes as u64).saturating_add(1));
        let mut out = Vec::new();
        dec.read_to_end(&mut out).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!("failed to decompress xz stream '{source_name}': {e}"),
            )
        })?;
        if out.len() > max_bytes {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("decompressed xz stream '{source_name}' exceeds {max_bytes} bytes"),
            ));
        }
        return Ok(Some(out));
    }
    if bytes.len() >= 4 && bytes[0..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        let dec = ruzstd::decoding::StreamingDecoder::new(bytes).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!("failed to decode zstd stream '{source_name}': {e}"),
            )
        })?;
        let mut out = Vec::new();
        dec.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("failed to decompress zstd stream '{source_name}': {e}"),
                )
            })?;
        if out.len() > max_bytes {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("decompressed zstd stream '{source_name}' exceeds {max_bytes} bytes"),
            ));
        }
        return Ok(Some(out));
    }
    Ok(None)
}

fn skip_rpm_header(
    source_name: &str,
    bytes: &[u8],
    offset: usize,
    align_8: bool,
) -> Result<usize, ToolError> {
    let Some(hdr) = bytes.get(offset..offset.saturating_add(16)) else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' has truncated RPM header at offset {offset}"),
        ));
    };
    if &hdr[0..4] != b"\x8e\xad\xe8\x01" {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' has invalid RPM header magic at offset {offset}"),
        ));
    }
    let nindex = usize::try_from(u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]])).unwrap_or(usize::MAX);
    let hsize = usize::try_from(u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]])).unwrap_or(usize::MAX);

    let index_bytes = nindex.checked_mul(16).ok_or_else(|| {
        ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' RPM header index count overflow"),
        )
    })?;
    let body_len = index_bytes.checked_add(hsize).ok_or_else(|| {
        ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' RPM header size overflow"),
        )
    })?;
    let total_len = 16usize.checked_add(body_len).ok_or_else(|| {
        ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' RPM header total length overflow"),
        )
    })?;
    let pad = if align_8 { (8 - (total_len % 8)) % 8 } else { 0 };
    let next = offset
        .checked_add(total_len)
        .and_then(|v| v.checked_add(pad))
        .ok_or_else(|| {
            ToolError::new(
                ErrorKind::Usage,
                format!("'{source_name}' RPM header end offset overflow"),
            )
        })?;
    if next > bytes.len() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' RPM header extends past end of file"),
        ));
    }
    Ok(next)
}

fn parse_rpm_string_array(store: &[u8], offset: usize, count: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(count.min(65536));
    let mut pos = offset;
    for _ in 0..count.min(65536) {
        let Some(slice) = store.get(pos..) else {
            break;
        };
        let Some(nul) = slice.iter().position(|&b| b == 0) else {
            break;
        };
        out.push(String::from_utf8_lossy(&slice[..nul]).into_owned());
        pos = pos.saturating_add(nul + 1);
    }
    out
}

/// Parses `(full_path, filesize, mode)` entries from an RPM main header so RPM v4.12+ stripped
/// CPIO (`07070X`) payloads can resolve each entry's path, size, and mode by 0-based index.
fn parse_rpm_file_table(bytes: &[u8], header_offset: usize) -> Vec<(String, u64, u32)> {
    let Some(hdr) = bytes.get(header_offset..header_offset.saturating_add(16)) else {
        return Vec::new();
    };
    if &hdr[0..4] != b"\x8e\xad\xe8\x01" {
        return Vec::new();
    }
    let nindex = usize::try_from(u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]])).unwrap_or(0);
    let hsize = usize::try_from(u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]])).unwrap_or(0);
    let Some(index_start) = header_offset.checked_add(16) else {
        return Vec::new();
    };
    let Some(index_bytes) = nindex.checked_mul(16) else {
        return Vec::new();
    };
    let Some(store_start) = index_start.checked_add(index_bytes) else {
        return Vec::new();
    };
    let Some(store_end) = store_start.checked_add(hsize) else {
        return Vec::new();
    };
    let Some(store) = bytes.get(store_start..store_end) else {
        return Vec::new();
    };

    let mut sizes_u32: Vec<u32> = Vec::new();
    let mut sizes_u64: Vec<u64> = Vec::new();
    let mut modes: Vec<u32> = Vec::new();
    let mut dir_indexes: Vec<u32> = Vec::new();
    let mut basenames: Vec<String> = Vec::new();
    let mut dirnames: Vec<String> = Vec::new();

    for i in 0..nindex.min(4096) {
        let rec_off = index_start.saturating_add(i * 16);
        let Some(rec) = bytes.get(rec_off..rec_off + 16) else {
            break;
        };
        let tag = u32::from_be_bytes([rec[0], rec[1], rec[2], rec[3]]);
        let tag_type = u32::from_be_bytes([rec[4], rec[5], rec[6], rec[7]]);
        let offset = usize::try_from(u32::from_be_bytes([rec[8], rec[9], rec[10], rec[11]])).unwrap_or(usize::MAX);
        let count = usize::try_from(u32::from_be_bytes([rec[12], rec[13], rec[14], rec[15]])).unwrap_or(0);

        match (tag, tag_type) {
            (1028, 4) => {
                // RPMTAG_FILESIZES (INT32)
                let end = offset.saturating_add(count.min(65536).saturating_mul(4));
                if let Some(slice) = store.get(offset..end) {
                    sizes_u32 = slice
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|c| u32::from_be_bytes(*c))
                        .collect();
                }
            }
            (5008, 5) => {
                // RPMTAG_LONGFILESIZES (INT64)
                let end = offset.saturating_add(count.min(65536).saturating_mul(8));
                if let Some(slice) = store.get(offset..end) {
                    sizes_u64 = slice
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|c| u64::from_be_bytes(*c))
                        .collect();
                }
            }
            (1030, 3) => {
                // RPMTAG_FILEMODES (INT16)
                let end = offset.saturating_add(count.min(65536).saturating_mul(2));
                if let Some(slice) = store.get(offset..end) {
                    modes = slice
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u32::from(u16::from_be_bytes(*c)))
                        .collect();
                }
            }
            (1116, 4) => {
                // RPMTAG_DIRINDEXES (INT32)
                let end = offset.saturating_add(count.min(65536).saturating_mul(4));
                if let Some(slice) = store.get(offset..end) {
                    dir_indexes = slice
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|c| u32::from_be_bytes(*c))
                        .collect();
                }
            }
            (1117, 8) => {
                // RPMTAG_BASENAMES (STRING_ARRAY)
                basenames = parse_rpm_string_array(store, offset, count);
            }
            (1118, 8) => {
                // RPMTAG_DIRNAMES (STRING_ARRAY)
                dirnames = parse_rpm_string_array(store, offset, count);
            }
            _ => {}
        }
    }

    let mut table = Vec::with_capacity(basenames.len());
    for (idx, base) in basenames.iter().enumerate() {
        let dir = dir_indexes
            .get(idx)
            .and_then(|&di| dirnames.get(usize::try_from(di).unwrap_or(usize::MAX)))
            .map_or("", String::as_str);
        let full_path = format!("{dir}{base}");
        let size = sizes_u64
            .get(idx)
            .copied()
            .or_else(|| sizes_u32.get(idx).copied().map(u64::from))
            .unwrap_or(0);
        let mode = modes.get(idx).copied().unwrap_or(0);
        table.push((full_path, size, mode));
    }
    table
}

fn parse_cpio_hex_u32(field: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(field).ok()?;
    let val = u32::from_str_radix(s, 16).ok()?;
    usize::try_from(val).ok()
}

fn parse_cpio_octal_usize(field: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(field).ok()?.trim();
    let val = u64::from_str_radix(s, 8).ok()?;
    usize::try_from(val).ok()
}

fn scan_newc_cpio_reader<R: Read>(
    source_name: &str,
    reader: &mut R,
    rpm_files: &[(String, u64, u32)],
    policy: PolicyMode,
) -> Result<NativeBinaryReport, ToolError> {
    let mut origins = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut tauri_commands = BTreeSet::new();
    let mut ipc_channels = BTreeSet::new();
    let mut auth_detected = AuthFlow::None;
    let mut total_read = 0usize;
    let mut scanned_binaries = 0usize;
    let mut scanned_jars = 0usize;
    let mut scanned_any = false;

    let mut magic = [0u8; 6];
    loop {
        if total_read
            .checked_add(16)
            .is_none_or(|n| n > MAX_TAR_STREAM_BYTES)
        {
            break;
        }
        if !read_exact_tar_payload(reader, &mut magic)? {
            break;
        }
        total_read += 6;

        let (raw_name, filesize, mode, align_4) = if &magic == b"07070X" {
            // RPM v4.12+ stripped CPIO header: "07070X" + 8-hex-digit file index + 2 NUL pad bytes.
            let mut rest = [0u8; 10];
            if !read_exact_tar_payload(reader, &mut rest)? {
                break;
            }
            total_read += 10;
            let file_idx = parse_cpio_hex_u32(&rest[0..8]).ok_or_else(|| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("'{source_name}' contains malformed stripped CPIO index"),
                )
            })?;
            let Some((path, size_u64, file_mode)) = rpm_files.get(file_idx) else {
                break;
            };
            let sz = usize::try_from(*size_u64).unwrap_or(usize::MAX);
            (path.clone(), sz, usize::try_from(*file_mode).unwrap_or(0), true)
        } else if &magic == b"070707" {
            // POSIX portable ASCII `odc` CPIO (76-byte header, no 4-byte alignment padding; used by macOS .pkg).
            let mut rest = [0u8; 70];
            if !read_exact_tar_payload(reader, &mut rest)? {
                break;
            }
            total_read += 70;
            let mode = parse_cpio_octal_usize(&rest[12..18]).unwrap_or(0);
            let namesize = parse_cpio_octal_usize(&rest[53..59]).ok_or_else(|| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("'{source_name}' contains malformed odc CPIO namesize"),
                )
            })?;
            let filesize = parse_cpio_octal_usize(&rest[59..70]).ok_or_else(|| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("'{source_name}' contains malformed odc CPIO filesize"),
                )
            })?;
            if namesize == 0 || namesize > 4096 {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!("'{source_name}' contains invalid odc CPIO filename length ({namesize})"),
                ));
            }
            if total_read
                .checked_add(namesize)
                .is_none_or(|n| n > MAX_TAR_STREAM_BYTES)
            {
                break;
            }
            let mut name_buf = vec![0u8; namesize];
            if !read_exact_tar_payload(reader, &mut name_buf)? {
                break;
            }
            total_read += namesize;
            while name_buf.last() == Some(&0) {
                name_buf.pop();
            }
            let raw_name = String::from_utf8_lossy(&name_buf).into_owned();
            if raw_name == "TRAILER!!!" {
                break;
            }
            (raw_name, filesize, mode, false)
        } else if &magic == b"070701" || &magic == b"070702" {
            let mut rest = [0u8; 104];
            if !read_exact_tar_payload(reader, &mut rest)? {
                break;
            }
            total_read += 104;

            let mode = parse_cpio_hex_u32(&rest[8..16]).unwrap_or(0);
            let filesize = parse_cpio_hex_u32(&rest[48..56]).ok_or_else(|| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("'{source_name}' contains malformed CPIO filesize"),
                )
            })?;
            let namesize = parse_cpio_hex_u32(&rest[88..96]).ok_or_else(|| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("'{source_name}' contains malformed CPIO namesize"),
                )
            })?;

            if namesize == 0 || namesize > 4096 {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!("'{source_name}' contains invalid CPIO filename length ({namesize})"),
                ));
            }
            if total_read
                .checked_add(namesize)
                .is_none_or(|n| n > MAX_TAR_STREAM_BYTES)
            {
                break;
            }
            let mut name_buf = vec![0u8; namesize];
            if !read_exact_tar_payload(reader, &mut name_buf)? {
                break;
            }
            total_read += namesize;
            while name_buf.last() == Some(&0) {
                name_buf.pop();
            }
            let raw_name = String::from_utf8_lossy(&name_buf).into_owned();

            let header_and_name = 110usize.saturating_add(namesize);
            let name_pad = (4 - (header_and_name % 4)) % 4;
            if name_pad > 0 && !skip_tar_bytes(reader, name_pad as u64, &mut total_read)? {
                break;
            }

            if raw_name == "TRAILER!!!" {
                break;
            }
            (raw_name, filesize, mode, true)
        } else {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("'{source_name}' contains malformed SVR4 newc CPIO magic"),
            ));
        };

        let norm = normalize_zip_entry_name(&raw_name);
        let lower = norm.to_ascii_lowercase();
        let is_regular_file = mode == 0 || (mode & 0o170000) == 0o100000;

        let max_allowed = if !is_regular_file {
            None
        } else if lower == "app.asar" || lower.ends_with("/app.asar") {
            Some(MAX_MACOS_ZIP_ASAR_BYTES)
        } else if ((lower.ends_with(".jar") || lower.ends_with(".war")) && scanned_jars < 4)
            || (is_candidate_archive_binary_path(&norm).is_some()
                && filesize >= 64
                && scanned_binaries < MAX_ARCHIVE_NATIVE_BINARIES)
        {
            Some(MAX_MACOS_ZIP_BINARY_BYTES)
        } else {
            None
        };

        let mut consumed = false;
        if let Some(limit) = max_allowed
            && filesize <= limit
            && total_read
                .checked_add(filesize)
                .is_some_and(|n| n <= MAX_TAR_STREAM_BYTES)
        {
            let mut payload = vec![0u8; filesize];
            if !read_exact_tar_payload(reader, &mut payload)? {
                break;
            }
            total_read += filesize;
            consumed = true;

            if lower == "app.asar" || lower.ends_with("/app.asar") {
                if let Ok(asar) = inspect_electron_asar_bytes(&norm, &payload, policy) {
                    scanned_any = true;
                    ipc_channels.extend(asar.ipc_channels);
                    for route in &asar.api_routes {
                        if let Some(n) = normalize_desktop_api_route(route) {
                            endpoints.insert(n);
                        }
                    }
                    origins.extend(extract_clean_desktop_origins(&asar.api_routes));
                }
            } else if lower.ends_with(".jar") || lower.ends_with(".war") {
                scanned_jars += 1;
                if let Ok(jvm) = inspect_jvm_archive_bytes(&norm, &payload, policy) {
                    scanned_any = true;
                    if auth_detected == AuthFlow::None && jvm.auth_detected != AuthFlow::None {
                        auth_detected = jvm.auth_detected;
                    }
                    origins.extend(jvm.origins);
                    endpoints.extend(jvm.endpoints);
                }
            } else if detect_native_binary_format(&payload).is_some() {
                scanned_binaries += 1;
                scanned_any = true;
                if let Ok(native) = inspect_native_binary_bytes(&norm, &payload, policy) {
                    if auth_detected == AuthFlow::None && native.auth_detected != AuthFlow::None {
                        auth_detected = native.auth_detected;
                    }
                    origins.extend(native.origins);
                    endpoints.extend(native.endpoints);
                    tauri_commands.extend(native.tauri_commands);
                }
            }
        }

        if !consumed
            && filesize > 0
            && !skip_tar_bytes(reader, filesize as u64, &mut total_read)?
        {
            break;
        }
        let data_pad = if align_4 { (4 - (filesize % 4)) % 4 } else { 0 };
        if data_pad > 0 && !skip_tar_bytes(reader, data_pad as u64, &mut total_read)? {
            break;
        }
    }

    if !scanned_any {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "'{source_name}' does not contain a recognized ELF/PE/Mach-O binary, Electron app.asar, or JVM .jar inside its CPIO payload"
            ),
        ));
    }

    Ok(NativeBinaryReport {
        format: "rpm".to_string(),
        origins: origins.into_iter().take(32).collect(),
        endpoints: endpoints
            .into_iter()
            .take(MAX_NATIVE_BINARY_ENDPOINTS)
            .collect(),
        auth_detected,
        tauri_commands: tauri_commands.into_iter().take(MAX_TAURI_COMMANDS).collect(),
        ipc_channels: ipc_channels.into_iter().take(MAX_TAURI_COMMANDS).collect(),
    })
}

/// Synthesizes a deterministic [`TargetSpec`] (`TargetKind::Desktop`) and [`EvidenceLedger`]
/// from an RPM `.rpm` package under `AuthorizedDeep` policy.
pub fn synthesize_from_rpm_bytes(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let report = inspect_rpm_bytes(source_name, bytes, policy)?;
    synthesize_from_native_report(cli_name, source_name, &report, policy)
}

// ---------------------------------------------------------------------------
// macOS `.pkg` (XAR `xar!` + zlib TOC + `pbzx`/gzip/xz/bzip2 `odc`/`newc` CPIO)
// ---------------------------------------------------------------------------

const MAX_XAR_TOC_BYTES: usize = 8 * 1024 * 1024;
const MAX_PBZX_DECOMPRESSED_BYTES: usize = 192 * 1024 * 1024;

/// Decodes an Apple `pbzx` chunked XZ stream (used by modern macOS `.pkg` `Payload` members)
/// into a bounded CPIO byte buffer.
fn decode_pbzx_stream(source_name: &str, bytes: &[u8]) -> Result<Vec<u8>, ToolError> {
    if bytes.len() < 12 || &bytes[0..4] != b"pbzx" {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is not a valid pbzx payload stream"),
        ));
    }
    let mut pos = 12usize;
    let mut out = Vec::new();
    let mut chunks = 0usize;
    while pos + 16 <= bytes.len() && chunks < 2048 && out.len() < MAX_PBZX_DECOMPRESSED_BYTES {
        let _uncomp_flags = u64::from_be_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]);
        let comp_len = usize::try_from(u64::from_be_bytes([
            bytes[pos + 8],
            bytes[pos + 9],
            bytes[pos + 10],
            bytes[pos + 11],
            bytes[pos + 12],
            bytes[pos + 13],
            bytes[pos + 14],
            bytes[pos + 15],
        ]))
        .unwrap_or(usize::MAX);
        pos += 16;
        let Some(chunk) = bytes.get(pos..pos.saturating_add(comp_len)) else {
            break;
        };
        pos = pos.saturating_add(comp_len);
        chunks += 1;
        let remaining = MAX_PBZX_DECOMPRESSED_BYTES.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        if chunk.len() >= 6 && chunk[0..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
            let mut dec = lzma_rust2::XzReader::new(chunk, true).take(remaining as u64);
            let _ = dec.read_to_end(&mut out);
        } else {
            let take = chunk.len().min(remaining);
            out.extend_from_slice(&chunk[..take]);
        }
    }
    Ok(out)
}

fn extract_xml_tag_u64(block: &str, tag: &str) -> Option<u64> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)?;
    block[start..start + end].trim().parse::<u64>().ok()
}

/// Extracts `(offset, length)` heap ranges for all `<file>` entries named `Payload` in a XAR TOC.
fn extract_xar_payload_ranges(toc_xml: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = toc_xml[cursor..].find("<name>Payload</name>") {
        let name_pos = cursor + rel;
        // In macOS XAR TOCs, `<data>` often precedes `<name>Payload</name>` inside `<file ...>`.
        let block_start = toc_xml[..name_pos]
            .rfind("<file")
            .unwrap_or_else(|| name_pos.saturating_sub(1024));
        let block_end = toc_xml[name_pos..].find("</file>").map_or_else(
            || toc_xml.len().min(name_pos + 2048),
            |e| name_pos + e + "</file>".len(),
        );
        let block = &toc_xml[block_start..block_end];
        if let Some(data_start) = block.find("<data>") {
            let data_block = &block[data_start..];
            if let (Some(off), Some(len)) = (
                extract_xml_tag_u64(data_block, "offset"),
                extract_xml_tag_u64(data_block, "length"),
            ) && let (Ok(off_u), Ok(len_u)) = (usize::try_from(off), usize::try_from(len))
                && len_u > 0
            {
                ranges.push((off_u, len_u));
            }
        }
        cursor = name_pos + "<name>Payload</name>".len();
        if ranges.len() >= 16 {
            break;
        }
    }
    ranges
}

/// Inspects a macOS `.pkg` installer (XAR `xar!` archive with zlib XML TOC and `pbzx`, gzip,
/// zstd, xz, bzip2, or raw `odc`/`newc` CPIO `Payload` members) under `AuthorizedDeep` policy.
pub fn inspect_macos_pkg_bytes(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<NativeBinaryReport, ToolError> {
    enforce_package_policy("macos-pkg", policy)?;

    if bytes.len() < 28 || &bytes[0..4] != b"xar!" {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is not a valid macOS .pkg / XAR archive (missing 'xar!' magic)"),
        ));
    }

    let hdr_size = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    let toc_comp_len = usize::try_from(u64::from_be_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]))
    .unwrap_or(usize::MAX);
    if hdr_size < 28 || toc_comp_len == 0 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' has invalid XAR header dimensions"),
        ));
    }
    let Some(heap_start) = hdr_size.checked_add(toc_comp_len) else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' XAR TOC length overflows archive bounds"),
        ));
    };
    let Some(toc_comp) = bytes.get(hdr_size..heap_start) else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' has truncated XAR TOC"),
        ));
    };

    let mut toc_bytes = Vec::new();
    flate2::read::ZlibDecoder::new(toc_comp)
        .take((MAX_XAR_TOC_BYTES as u64).saturating_add(1))
        .read_to_end(&mut toc_bytes)
        .map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!("'{source_name}' has invalid zlib-compressed XAR TOC: {e}"),
            )
        })?;
    if toc_bytes.len() > MAX_XAR_TOC_BYTES {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' XAR TOC exceeds {MAX_XAR_TOC_BYTES} bytes"),
        ));
    }
    let toc_xml = String::from_utf8_lossy(&toc_bytes);
    let payload_ranges = extract_xar_payload_ranges(&toc_xml);
    if payload_ranges.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' XAR archive does not contain any Payload entries"),
        ));
    }

    let mut origins = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut tauri_commands = BTreeSet::new();
    let mut ipc_channels = BTreeSet::new();
    let mut auth_detected = AuthFlow::None;
    let mut scanned_any_payload = false;

    for (off, len) in payload_ranges {
        let Some(start) = heap_start.checked_add(off) else {
            continue;
        };
        let Some(end) = start.checked_add(len) else {
            continue;
        };
        let Some(payload) = bytes.get(start..end) else {
            continue;
        };

        let cpio_res = if payload.len() >= 4 && &payload[0..4] == b"pbzx" {
            decode_pbzx_stream(source_name, payload).and_then(|decoded| {
                let mut cursor = std::io::Cursor::new(decoded);
                scan_newc_cpio_reader(source_name, &mut cursor, &[], policy)
            })
        } else if payload.len() >= 2 && payload[0] == 0x1f && payload[1] == 0x8b {
            let mut gz = GzDecoder::new(payload);
            scan_newc_cpio_reader(source_name, &mut gz, &[], policy)
        } else if payload.len() >= 2
            && payload[0] == 0x78
            && matches!(payload[1], 0x01 | 0x5e | 0x9c | 0xda)
        {
            let mut z = flate2::read::ZlibDecoder::new(payload);
            scan_newc_cpio_reader(source_name, &mut z, &[], policy)
        } else if payload.len() >= 6 && payload[0..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
            let mut dec = lzma_rust2::XzReader::new(payload, true);
            scan_newc_cpio_reader(source_name, &mut dec, &[], policy)
        } else if payload.len() >= 3 && &payload[0..3] == b"BZh" {
            let mut dec = bzip2_rs::DecoderReader::new(payload);
            scan_newc_cpio_reader(source_name, &mut dec, &[], policy)
        } else if payload.len() >= 4 && payload[0..4] == [0x28, 0xb5, 0x2f, 0xfd] {
            ruzstd::decoding::StreamingDecoder::new(payload)
                .map_err(|e| {
                    ToolError::new(
                        ErrorKind::Usage,
                        format!("'{source_name}' has invalid zstd Payload: {e}"),
                    )
                })
                .and_then(|mut dec| scan_newc_cpio_reader(source_name, &mut dec, &[], policy))
        } else if payload.len() >= 6
            && (&payload[0..6] == b"070707"
                || &payload[0..6] == b"070701"
                || &payload[0..6] == b"070702")
        {
            let mut cursor = std::io::Cursor::new(payload);
            scan_newc_cpio_reader(source_name, &mut cursor, &[], policy)
        } else {
            continue;
        };

        if let Ok(rep) = cpio_res {
            scanned_any_payload = true;
            origins.extend(rep.origins);
            endpoints.extend(rep.endpoints);
            tauri_commands.extend(rep.tauri_commands);
            ipc_channels.extend(rep.ipc_channels);
            if auth_detected == AuthFlow::None && rep.auth_detected != AuthFlow::None {
                auth_detected = rep.auth_detected;
            }
        }
    }

    if !scanned_any_payload {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "'{source_name}' does not contain a recognized ELF/PE/Mach-O binary, Electron app.asar, or JVM .jar inside its .pkg Payload"
            ),
        ));
    }

    Ok(NativeBinaryReport {
        format: "macos-pkg".to_string(),
        origins: origins.into_iter().take(32).collect(),
        endpoints: endpoints
            .into_iter()
            .take(MAX_NATIVE_BINARY_ENDPOINTS)
            .collect(),
        auth_detected,
        tauri_commands: tauri_commands.into_iter().take(MAX_TAURI_COMMANDS).collect(),
        ipc_channels: ipc_channels.into_iter().take(MAX_TAURI_COMMANDS).collect(),
    })
}

/// Synthesizes a deterministic [`TargetSpec`] (`TargetKind::Desktop`) and [`EvidenceLedger`]
/// from a macOS `.pkg` installer under `AuthorizedDeep` policy.
pub fn synthesize_from_macos_pkg_bytes(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let report = inspect_macos_pkg_bytes(source_name, bytes, policy)?;
    synthesize_from_native_report(cli_name, source_name, &report, policy)
}

// ---------------------------------------------------------------------------
// AppImage `.AppImage` (ELF Stub + SquashFS `hsqs` / ISO9660 `CD001`) Inspection & Synthesis
// ---------------------------------------------------------------------------

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    memchr::memmem::find(haystack, needle)
}

/// Inspects a Linux `.AppImage` bundle (Type 2 ELF+SquashFS `hsqs`/`sqsh` or Type 1 ELF+ISO9660
/// `CD001`) under `AuthorizedDeep` policy.
///
/// Scans both the ELF runtime stub and the embedded SquashFS/ISO9660 region (including bounded
/// zlib/gzip decompression of SquashFS data blocks) to recover `.desktop` metadata, Electron/Tauri
/// JS assets, URLs, API routes, and IPC commands.
pub fn inspect_appimage_bytes(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<NativeBinaryReport, ToolError> {
    enforce_package_policy("appimage-package", policy)?;

    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is not a valid AppImage (missing ELF runtime header)"),
        ));
    }

    let search_cap = bytes.len().min(4 * 1024 * 1024);
    let fs_offset = find_subslice(&bytes[4..search_cap], b"hsqs")
        .or_else(|| find_subslice(&bytes[4..search_cap], b"sqsh"))
        .or_else(|| find_subslice(&bytes[4..search_cap], b"CD001"))
        .map(|rel| rel + 4);

    let Some(fs_off) = fs_offset else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "'{source_name}' does not contain a recognized AppImage SquashFS ('hsqs') or ISO9660 ('CD001') payload"
            ),
        ));
    };

    let scan_slice = &bytes[..bytes.len().min(MAX_NATIVE_BINARY_SCAN_BYTES)];
    let mut origins = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut auth_hints = BTreeSet::new();
    let mut tauri_commands = BTreeSet::new();
    let mut ipc_channels = BTreeSet::new();

    // 1. Scan raw printable ASCII runs across ELF stub + SquashFS/ISO9660 region.
    scan_printable_ascii_bytes(scan_slice, &mut origins, &mut endpoints, &mut auth_hints);
    let mut has_tauri = scan_tauri_bytes(scan_slice, &mut tauri_commands);

    // 2. Scan embedded zlib/gzip compressed blocks inside the SquashFS/ISO9660 region.
    let fs_region = &scan_slice[fs_off..];
    scan_embedded_compressed_streams(
        fs_region,
        MAX_EMBEDDED_TOTAL_DECOMPRESSED_BYTES,
        |chunk| {
            scan_printable_ascii_bytes(chunk, &mut origins, &mut endpoints, &mut auth_hints);
            if scan_tauri_bytes_with_marker(chunk, has_tauri, &mut tauri_commands) {
                has_tauri = true;
            }
            let text = String::from_utf8_lossy(chunk);
            let mut js_routes = BTreeSet::new();
            scan_electron_js(&text, &mut ipc_channels, &mut js_routes);
            for route in &js_routes {
                if let Some(norm) = normalize_desktop_api_route(route) {
                    endpoints.insert(norm);
                }
            }
            origins.extend(extract_clean_desktop_origins(
                &js_routes.into_iter().collect::<Vec<_>>(),
            ));
        },
    );

    filter_source_specific_noise(source_name, &mut endpoints);

    let origins_vec: Vec<String> = origins.into_iter().take(32).collect();
    let endpoints_vec: Vec<String> = endpoints
        .into_iter()
        .take(MAX_NATIVE_BINARY_ENDPOINTS)
        .collect();
    let tauri_vec: Vec<String> = tauri_commands
        .into_iter()
        .take(MAX_TAURI_COMMANDS)
        .collect();
    let ipc_vec: Vec<String> = ipc_channels.into_iter().take(MAX_TAURI_COMMANDS).collect();

    let base_url = select_native_base_url(source_name, source_name, &origins_vec);
    let auth_detected = infer_native_auth_flow(
        source_name,
        &base_url,
        &auth_hints,
        &endpoints_vec,
        &origins_vec,
    );

    Ok(NativeBinaryReport {
        format: "appimage".to_string(),
        origins: origins_vec,
        endpoints: endpoints_vec,
        auth_detected,
        tauri_commands: tauri_vec,
        ipc_channels: ipc_vec,
    })
}

/// Synthesizes a deterministic [`TargetSpec`] (`TargetKind::Desktop`) and [`EvidenceLedger`]
/// from a Linux `.AppImage` bundle under `AuthorizedDeep` policy.
pub fn synthesize_from_appimage_bytes(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let report = inspect_appimage_bytes(source_name, bytes, policy)?;
    synthesize_from_native_report(cli_name, source_name, &report, policy)
}

// ---------------------------------------------------------------------------
// macOS `.dmg` (Apple UDIF `koly` Trailer / HFS+ / Mach-O) Inspection & Synthesis
// ---------------------------------------------------------------------------

fn is_dmg_image(bytes: &[u8]) -> bool {
    // 1. Apple UDIF `koly` trailer in last 512 bytes.
    if bytes.len() >= 512 && &bytes[bytes.len() - 512..bytes.len() - 508] == b"koly" {
        return true;
    }
    // 2. Uncompressed HFS+ / HFSX volume header (`H+` or `HX` at offset 1024).
    if bytes.len() >= 1026 && matches!(&bytes[1024..1026], b"H+" | b"HX") {
        return true;
    }
    // 3. Embedded Mach-O or Info.plist in a raw disk image slice.
    let head = &bytes[..bytes.len().min(64 * 1024)];
    find_subslice(head, b"CFBundleIdentifier").is_some()
        || find_subslice(head, b"bplist00").is_some()
}

/// Returns `true` when a macOS `CFBundleIdentifier` belongs to a helper/agent/XPC sub-bundle
/// (e.g. `com.example.App.Helper`, `com.example.App.Helper.Renderer`, `com.example.App.Agent`,
/// `com.example.App.XPCService`) rather than the main application bundle.
fn is_dmg_sub_bundle_id(bundle_id: &str) -> bool {
    let low_full = bundle_id.to_ascii_lowercase();
    if low_full.starts_with("com.apple.")
        || low_full.starts_with("org.python.")
        || low_full.starts_with("org.sparkle-project.")
        || low_full.starts_with("org.chromium.")
        || low_full.starts_with("com.github.electron.")
        || low_full.starts_with("com.electron.")
        || low_full.starts_with("io.sentry.")
        || low_full.starts_with("org.qt-project.")
    {
        return true;
    }
    bundle_id.split('.').any(|seg| {
        let low = seg.to_ascii_lowercase();
        low == "helper"
            || low == "agent"
            || low == "xpc"
            || low == "xpcservice"
            || low.ends_with("helper")
            || low.ends_with("agent")
            || low.ends_with("xpc")
            || low.starts_with("xpc")
    })
}

#[allow(clippy::too_many_arguments)]
fn merge_dmg_plist_candidate(
    cand_name: Option<String>,
    cand_bundle_id: Option<String>,
    cand_version: Option<String>,
    cand_executable: Option<String>,
    app_name: &mut Option<String>,
    bundle_id: &mut Option<String>,
    version: &mut Option<String>,
    executable: &mut Option<String>,
) {
    let upgrade_from_sub_bundle = match (bundle_id.as_deref(), cand_bundle_id.as_deref()) {
        (Some(existing), Some(cand)) => {
            is_dmg_sub_bundle_id(existing) && !is_dmg_sub_bundle_id(cand)
        }
        _ => false,
    };

    if upgrade_from_sub_bundle {
        *bundle_id = cand_bundle_id;
        if cand_name.is_some() {
            *app_name = cand_name;
        }
        if cand_version.is_some() {
            *version = cand_version;
        }
        if cand_executable.is_some() {
            *executable = cand_executable;
        }
        return;
    }

    if bundle_id.is_none() && cand_bundle_id.is_some() {
        *bundle_id = cand_bundle_id;
    }
    if app_name.is_none() && cand_name.is_some() {
        *app_name = cand_name;
    }
    if version.is_none() && cand_version.is_some() {
        *version = cand_version;
    }
    if executable.is_none() && cand_executable.is_some() {
        *executable = cand_executable;
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_xml_plist_text(
    xml: &str,
    app_name: &mut Option<String>,
    bundle_id: &mut Option<String>,
    version: &mut Option<String>,
    executable: &mut Option<String>,
    url_schemes: &mut BTreeSet<String>,
) {
    if !(xml.contains("CFBundleIdentifier") || xml.contains("CFBundleExecutable")) {
        return;
    }
    let cand_name = extract_xml_plist_string(xml, "CFBundleDisplayName")
        .or_else(|| extract_xml_plist_string(xml, "CFBundleName"));
    let cand_bundle_id = extract_xml_plist_string(xml, "CFBundleIdentifier");
    let cand_version = extract_xml_plist_string(xml, "CFBundleShortVersionString")
        .or_else(|| extract_xml_plist_string(xml, "CFBundleVersion"));
    let cand_executable = extract_xml_plist_string(xml, "CFBundleExecutable");
    merge_dmg_plist_candidate(
        cand_name,
        cand_bundle_id,
        cand_version,
        cand_executable,
        app_name,
        bundle_id,
        version,
        executable,
    );
    for scheme in extract_xml_plist_string_array(xml, "CFBundleURLSchemes") {
        url_schemes.insert(scheme);
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_dmg_chunk_for_plist(
    chunk: &[u8],
    app_name: &mut Option<String>,
    bundle_id: &mut Option<String>,
    version: &mut Option<String>,
    executable: &mut Option<String>,
    url_schemes: &mut BTreeSet<String>,
    api_routes: &mut BTreeSet<String>,
) {
    // Scan all XML Info.plist blocks in the chunk (skip UDIF partition-map plists lacking CFBundle* keys).
    let mut found_xml_block = false;
    let mut offset = 0usize;
    while offset < chunk.len() {
        let Some(rel_start) = find_subslice(&chunk[offset..], b"<?xml") else {
            break;
        };
        let plist_pos = offset + rel_start;
        let Some(end_rel) = find_subslice(&chunk[plist_pos..], b"</plist>") else {
            break;
        };
        let end_pos = plist_pos + end_rel + 8;
        if let Ok(xml) = std::str::from_utf8(&chunk[plist_pos..end_pos]) {
            found_xml_block = true;
            apply_xml_plist_text(xml, app_name, bundle_id, version, executable, url_schemes);
        }
        offset = end_pos;
    }
    if !found_xml_block
        && let Ok(text) = std::str::from_utf8(chunk)
    {
        apply_xml_plist_text(text, app_name, bundle_id, version, executable, url_schemes);
    }

    // Check for embedded binary plist (`bplist00`).
    if let Some(bp_pos) = find_subslice(chunk, b"bplist00") {
        let bp_slice = &chunk[bp_pos..chunk.len().min(bp_pos.saturating_add(256 * 1024))];
        let mut cand_name = None;
        let mut cand_bundle_id = None;
        let mut cand_version = None;
        let mut cand_executable = None;
        let parsed = extract_bplist00_dict_macos_metadata(
            bp_slice,
            &mut cand_name,
            &mut cand_bundle_id,
            &mut cand_version,
            &mut cand_executable,
            url_schemes,
            api_routes,
        );
        if !parsed
            && let Ok(strings) = crate::mobile::parse_bplist00_strings(bp_slice)
        {
            extract_bplist_macos_metadata(
                &strings,
                &mut cand_name,
                &mut cand_bundle_id,
                &mut cand_version,
                &mut cand_executable,
                url_schemes,
                api_routes,
            );
        }
        merge_dmg_plist_candidate(
            cand_name,
            cand_bundle_id,
            cand_version,
            cand_executable,
            app_name,
            bundle_id,
            version,
            executable,
        );
    }
}

/// Inspects a macOS `.dmg` disk image (Apple UDIF `koly` trailer or HFS+/Mach-O image) under
/// `AuthorizedDeep` policy.
///
/// Scans bounded zlib/gzip-compressed UDIF blocks and raw regions to recover embedded `Info.plist`
/// (XML or `bplist00`), Mach-O URLs/routes, and Tauri/Electron IPC commands.
pub fn inspect_dmg_bytes(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<MacosAppReport, ToolError> {
    enforce_package_policy("dmg-package", policy)?;

    if !is_dmg_image(bytes) {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "'{source_name}' is not a valid macOS .dmg disk image (missing UDIF 'koly' trailer or HFS+/Info.plist payload)"
            ),
        ));
    }

    let scan_end = if bytes.len() >= 512 && &bytes[bytes.len() - 512..bytes.len() - 508] == b"koly"
    {
        bytes.len() - 512
    } else {
        bytes.len()
    };
    let scan_slice = &bytes[..scan_end.min(MAX_NATIVE_BINARY_SCAN_BYTES)];

    let mut app_name: Option<String> = None;
    let mut bundle_id: Option<String> = None;
    let mut version: Option<String> = None;
    let mut executable: Option<String> = None;
    let mut url_schemes = BTreeSet::new();
    let mut origins = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut auth_hints = BTreeSet::new();
    let mut tauri_commands = BTreeSet::new();
    let mut ipc_channels = BTreeSet::new();
    let mut api_routes = BTreeSet::new();

    // 1. Scan raw region.
    scan_dmg_chunk_for_plist(
        scan_slice,
        &mut app_name,
        &mut bundle_id,
        &mut version,
        &mut executable,
        &mut url_schemes,
        &mut api_routes,
    );
    scan_printable_ascii_bytes(scan_slice, &mut origins, &mut endpoints, &mut auth_hints);
    let mut has_tauri = scan_tauri_bytes(scan_slice, &mut tauri_commands);

    // 2. Scan bounded zlib/gzip-compressed UDIF blocks.
    let blocks_scanned = scan_embedded_compressed_streams(
        scan_slice,
        MAX_EMBEDDED_TOTAL_DECOMPRESSED_BYTES,
        |chunk| {
            scan_dmg_chunk_for_plist(
                chunk,
                &mut app_name,
                &mut bundle_id,
                &mut version,
                &mut executable,
                &mut url_schemes,
                &mut api_routes,
            );
            scan_printable_ascii_bytes(chunk, &mut origins, &mut endpoints, &mut auth_hints);
            if scan_tauri_bytes_with_marker(chunk, has_tauri, &mut tauri_commands) {
                has_tauri = true;
            }
            let text = String::from_utf8_lossy(chunk);
            let mut js_routes = BTreeSet::new();
            scan_electron_js(&text, &mut ipc_channels, &mut js_routes);
            for r in js_routes {
                api_routes.insert(r);
            }
        },
    );

    filter_source_specific_noise(source_name, &mut endpoints);

    let origins_vec: Vec<String> = origins.iter().take(32).cloned().collect();
    let endpoints_vec: Vec<String> = endpoints
        .iter()
        .take(MAX_NATIVE_BINARY_ENDPOINTS)
        .cloned()
        .collect();
    let base_url = select_native_base_url(source_name, source_name, &origins_vec);
    let auth_detected = infer_native_auth_flow(
        source_name,
        &base_url,
        &auth_hints,
        &endpoints_vec,
        &origins_vec,
    );

    for o in origins_vec {
        api_routes.insert(o);
    }
    for ep in endpoints_vec {
        api_routes.insert(ep);
    }

    if app_name.is_none() {
        app_name = source_name
            .rsplit('/')
            .next()
            .unwrap_or(source_name)
            .split('.')
            .next()
            .filter(|s| !s.is_empty())
            .map(String::from);
    }

    Ok(MacosAppReport {
        app_name,
        bundle_id,
        version,
        executable,
        url_schemes: url_schemes.into_iter().collect(),
        sdef_files: Vec::new(),
        sdef_commands: Vec::new(),
        has_electron_asar: false,
        ipc_channels: ipc_channels.into_iter().take(MAX_TAURI_COMMANDS).collect(),
        tauri_commands: tauri_commands.into_iter().take(MAX_TAURI_COMMANDS).collect(),
        api_routes: api_routes.into_iter().collect(),
        entries_count: blocks_scanned.max(1),
        auth_detected,
    })
}

/// Synthesizes a deterministic [`TargetSpec`] (`TargetKind::Desktop`) and [`EvidenceLedger`]
/// from a macOS `.dmg` disk image under `AuthorizedDeep` policy.
pub fn synthesize_from_dmg_bytes(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let report = inspect_dmg_bytes(source_name, bytes, policy)?;

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();
    let mut seen_commands = reserved_cli_commands();

    let display_name = report
        .app_name
        .clone()
        .unwrap_or_else(|| cli_name.to_string());
    let bundle_id_str = report
        .bundle_id
        .clone()
        .unwrap_or_else(|| format!("app.{cli_name}"));
    let version = report
        .version
        .as_deref()
        .map_or_else(|| "0.1.0".to_string(), normalize_semver_version);

    for cmd in &report.tauri_commands {
        push_tauri_ipc_endpoint(
            &mut ledger,
            &mut endpoints,
            &mut seen_commands,
            source_name,
            cmd,
        );
    }

    for channel in &report.ipc_channels {
        push_electron_ipc_endpoint(
            &mut ledger,
            &mut endpoints,
            &mut seen_commands,
            source_name,
            channel,
        );
    }

    if !report.url_schemes.is_empty() {
        let cmd_path = unique_desktop_command_path("url", "open", &mut seen_commands);
        let schemes_list = report.url_schemes.join(", ");
        let ev_id = ledger.insert(EvidenceRecord::new(
            SourceKind::DesktopIpc,
            format!("{source_name}#Info.plist/CFBundleURLSchemes"),
            format!("macOS DMG URL schemes [{schemes_list}] -> {cmd_path}"),
            Confidence::Verified,
            serde_json::json!({
                "transport": "macos-url-scheme",
                "bundle_id": bundle_id_str,
                "url_schemes": report.url_schemes,
            }),
        ));
        endpoints.push(EndpointSpec {
            command_path: cmd_path,
            description: format!("Open a custom URL scheme handled by {display_name} ({schemes_list})"),
            method: "OPEN_URL".to_string(),
            path_template: "/macos/open-url".to_string(),
            effects: Effects::NonIdempotent,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            destructive: false,
            idempotency_header: None,
            static_headers: Vec::new(),
            params: vec![ParamSpec {
                default: None,
                name: "url".to_string(),
                cli_flag: "--url".to_string(),
                location: ParamLocation::Body,
                param_type: "string".to_string(),
                required: true,
                description: Some(format!("URL using one of: {schemes_list}")),
            }],
            output_fields: vec![OutputField {
                name: "opened".to_string(),
                field_type: FieldType::Boolean,
                nullable: false,
                enum_values: Vec::new(),
                items: None,
                fields: None,
            }],
            media_type: None,
            evidence_ids: vec![ev_id],
        });
    }

    for route in &report.api_routes {
        if route.starts_with('/')
            && let Some(norm_path) = normalize_native_binary_route(route)
        {
            push_native_binary_http_endpoint(
                &mut ledger,
                &mut endpoints,
                &mut seen_commands,
                source_name,
                "dmg",
                &norm_path,
            );
        }
    }

    if endpoints.is_empty() {
        let lifecycle_specs: [(&str, &str, &str, &str, Effects, bool, &str); 4] = [
            (
                "app",
                "launch",
                "OPEN_APP",
                "/macos/app/launch",
                Effects::NonIdempotent,
                false,
                "Launch macOS application bundle",
            ),
            (
                "app",
                "status",
                "OSASCRIPT",
                "/macos/app/status",
                Effects::ReadOnly,
                false,
                "Check macOS application running state and bundle metadata",
            ),
            (
                "app",
                "quit",
                "OSASCRIPT",
                "/macos/app/quit",
                Effects::Idempotent,
                true,
                "Quit running macOS application bundle",
            ),
            (
                "defaults",
                "read",
                "DEFAULTS_READ",
                "/macos/defaults/read",
                Effects::ReadOnly,
                false,
                "Read macOS user defaults domain for this application",
            ),
        ];

        for (group, action, method, path_tpl, effects, destructive, desc) in lifecycle_specs {
            let cmd_path = unique_desktop_command_path(group, action, &mut seen_commands);
            let ev_id = ledger.insert(EvidenceRecord::new(
                SourceKind::DesktopIpc,
                format!("{source_name}#Info.plist/{group}/{action}"),
                format!("macOS DMG bundle '{bundle_id_str}' -> {cmd_path}"),
                Confidence::Medium,
                serde_json::json!({
                    "transport": "macos-dmg",
                    "app_name": display_name,
                    "bundle_id": bundle_id_str,
                    "executable": report.executable,
                    "command_path": cmd_path,
                }),
            ));
            endpoints.push(EndpointSpec {
                command_path: cmd_path,
                description: format!("{desc} ({display_name} / {bundle_id_str})"),
                method: method.to_string(),
                path_template: path_tpl.to_string(),
                effects,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive,
                idempotency_header: None,
                static_headers: Vec::new(),
                params: Vec::new(),
                output_fields: vec![OutputField {
                    name: "bundle_id".to_string(),
                    field_type: FieldType::String,
                    nullable: false,
                    enum_values: Vec::new(),
                    items: None,
                    fields: None,
                }],
                media_type: None,
                evidence_ids: vec![ev_id],
            });
        }
    }

    endpoints.sort_by(|a, b| a.command_path.cmp(&b.command_path));

    let extra_origins = extract_clean_desktop_origins(&report.api_routes);
    let auth = rebind_auth_flow_env_var(&report.auth_detected, cli_name);
    let unknowns = vec![ResidualUnknown {
        id: "unk_dmg_runtime".to_string(),
        kind: "desktop_ipc_schema".to_string(),
        question: format!(
            "Static .dmg inspection of '{display_name}' recovered candidate metadata/routes/IPC commands without live runtime schemas."
        ),
        suggested_action:
            "Verify HTTP routes, Tauri/Electron IPC payloads, or macOS automation capabilities on an authorized host."
                .to_string(),
        resolved: false,
    }];

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version,
            description: format!(
                "macOS Desktop CLI synthesized from '{display_name}' ({bundle_id_str}, .dmg)"
            ),
            kind: TargetKind::Desktop,
            policy,
            base_url: format!("macos-app://{bundle_id_str}"),
            extra_origins,
            auth,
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

    fn build_test_asar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut root_files = serde_json::Map::new();
        let mut payload = Vec::new();
        for (path, content) in entries {
            let parts: Vec<&str> = path.split('/').collect();
            insert_asar_entry(&mut root_files, &parts, payload.len(), content.len());
            payload.extend_from_slice(content);
        }
        let header_json = serde_json::json!({ "files": root_files });
        let json_bytes = serde_json::to_vec(&header_json).unwrap();
        let pad = (4 - (json_bytes.len() % 4)) % 4;
        let header_payload_size = (4 + json_bytes.len() + pad) as u32;
        let header_size = header_payload_size + 4;

        let mut out = Vec::new();
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&header_payload_size.to_le_bytes());
        out.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&json_bytes);
        out.extend(std::iter::repeat_n(0u8, pad));
        out.extend_from_slice(&payload);
        out
    }

    fn insert_asar_entry(
        dir: &mut serde_json::Map<String, serde_json::Value>,
        parts: &[&str],
        offset: usize,
        size: usize,
    ) {
        if parts.len() == 1 {
            dir.insert(
                parts[0].to_string(),
                serde_json::json!({ "offset": offset.to_string(), "size": size }),
            );
            return;
        }
        let sub = dir
            .entry(parts[0].to_string())
            .or_insert_with(|| serde_json::json!({ "files": {} }));
        let sub_files = sub
            .as_object_mut()
            .unwrap()
            .get_mut("files")
            .unwrap()
            .as_object_mut()
            .unwrap();
        insert_asar_entry(sub_files, &parts[1..], offset, size);
    }

    fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data) in entries {
            let local_off = out.len() as u32;
            let name_bytes = name.as_bytes();
            let sz = data.len() as u32;

            out.extend_from_slice(&ZIP_SIG_LOCAL_HEADER.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            cd.extend_from_slice(&ZIP_SIG_CD_HEADER.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&sz.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_off = out.len() as u32;
        let cd_sz = cd.len() as u32;
        out.extend_from_slice(&cd);

        out.extend_from_slice(&ZIP_SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_sz.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn build_minimal_bplist00(strings: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"bplist00");
        let mut offsets = Vec::new();
        for s in strings {
            offsets.push(out.len() as u8);
            let b = s.as_bytes();
            if b.len() < 15 {
                out.push(0x50 | (b.len() as u8));
            } else {
                out.push(0x5F);
                out.push(0x10); // 1-byte int length
                out.push(b.len() as u8);
            }
            out.extend_from_slice(b);
        }
        let offset_table_start = out.len() as u64;
        out.extend_from_slice(&offsets);
        // 32-byte trailer
        out.extend_from_slice(&[0u8; 6]);
        out.push(1); // offset_size
        out.push(1); // ref_size
        out.extend_from_slice(&(strings.len() as u64).to_be_bytes());
        out.extend_from_slice(&0u64.to_be_bytes()); // top_object
        out.extend_from_slice(&offset_table_start.to_be_bytes());
        out
    }

    #[test]
    fn asar_synthesis_skips_node_modules_and_avoids_reserved_collisions() {
        let asar = build_test_asar(&[
            (
                "src/main.js",
                br#"
                    ipcMain.handle('notes:list', () => []);
                    ipcMain.handle('schema:export', () => ({}));
                    ipcMain.handle('auth:login', () => true);
                    ipcRenderer.invoke(`dynamic:${id}`);
                "#,
            ),
            (
                "node_modules/fake-pkg/index.js",
                br#"ipcMain.handle('noise:ignore-me', () => null);"#,
            ),
        ]);

        assert!(
            synthesize_from_asar_bytes("notes", "app.asar", &asar, PolicyMode::CleanRoom).is_err()
        );

        let bundle =
            synthesize_from_asar_bytes("notes", "app.asar", &asar, PolicyMode::AuthorizedDeep)
                .unwrap();
        let cmds: Vec<&str> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| e.command_path.as_str())
            .collect();
        assert_eq!(cmds, vec!["ipc-auth login", "ipc-schema export", "notes list"]);

        let spec = compile_target_to_clispec(&bundle.target);
        let report = validate_clispec(&spec);
        assert_eq!(report.score, 100, "findings: {:?}", report.findings);
    }

    #[test]
    fn macos_app_zip_prefers_top_level_info_plist_and_synthesizes_sdef() {
        let nested_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>org.sparkle.Updater</string>
  <key>CFBundleName</key><string>Updater</string>
</dict></plist>"#;
        let main_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.Reader</string>
  <key>CFBundleName</key><string>Reader</string>
  <key>CFBundleShortVersionString</key><string>2.1.0</string>
  <key>CFBundleExecutable</key><string>Reader</string>
  <key>CFBundleURLSchemes</key><array><string>reader-app</string></array>
</dict></plist>"#;
        let sdef = br#"<?xml version="1.0" encoding="UTF-8"?>
<dictionary title="Reader">
  <suite name="Standard">
    <command name="open location" description="Open a feed URL">
      <direct-parameter type="text"/>
      <parameter name="output" type="text" optional="yes"/>
      <result type="boolean"/>
    </command>
  </suite>
</dictionary>"#;

        let zip = build_stored_zip(&[
            (
                "Reader.app/Contents/Frameworks/Sparkle.framework/Versions/B/Updater.app/Contents/Info.plist",
                nested_plist,
            ),
            ("Reader.app/Contents/Info.plist", main_plist),
            ("Reader.app/Contents/Resources/Reader.sdef", sdef),
        ]);

        assert!(
            inspect_macos_app_zip_bytes("Reader.app.zip", &zip, PolicyMode::CleanRoom).is_err()
        );

        let report =
            inspect_macos_app_zip_bytes("Reader.app.zip", &zip, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.bundle_id.as_deref(), Some("com.example.Reader"));
        assert_eq!(report.app_name.as_deref(), Some("Reader"));
        assert_eq!(report.version.as_deref(), Some("2.1.0"));
        assert_eq!(report.url_schemes, vec!["reader-app"]);
        assert_eq!(report.sdef_commands, vec!["open-location"]);

        let bundle = synthesize_from_macos_app_zip_bytes(
            "reader",
            "Reader.app.zip",
            &zip,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        let cmds: Vec<&str> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| e.command_path.as_str())
            .collect();
        assert_eq!(cmds, vec!["open-location", "url open"]);
        // Verify global flag `--output` collision was avoided
        let open_loc = &bundle.target.endpoints[0];
        assert!(open_loc.params.iter().any(|p| p.cli_flag == "--arg-output"));

        let spec = compile_target_to_clispec(&bundle.target);
        assert_eq!(validate_clispec(&spec).score, 100);
    }

    #[test]
    fn macos_app_zip_supports_binary_plist_and_lifecycle_fallback() {
        let bplist = build_minimal_bplist00(&[
            "CFBundleName",
            "ClipTool",
            "CFBundleIdentifier",
            "org.ex.Clip",
            "CFBundleShortVersionString",
            "1.4.2",
        ]);
        let zip = build_stored_zip(&[("ClipTool.app/Contents/Info.plist", &bplist)]);

        let report =
            inspect_macos_app_zip_bytes("ClipTool.app.zip", &zip, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(report.app_name.as_deref(), Some("ClipTool"));
        assert_eq!(report.bundle_id.as_deref(), Some("org.ex.Clip"));
        assert_eq!(report.version.as_deref(), Some("1.4.2"));

        let bundle = synthesize_from_macos_app_zip_bytes(
            "cliptool",
            "ClipTool.app.zip",
            &zip,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        let cmds: Vec<&str> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| e.command_path.as_str())
            .collect();
        assert_eq!(
            cmds,
            vec!["app launch", "app quit", "app status", "defaults read"]
        );
        let spec = compile_target_to_clispec(&bundle.target);
        assert_eq!(validate_clispec(&spec).score, 100);
    }

    #[test]
    fn macos_app_zip_synthesizes_embedded_electron_asar() {
        let asar = build_test_asar(&[(
            "src/index.js",
            br#"ipcMain.handle('workspace:open', () => true);"#,
        )]);
        let main_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.ElectronDesk</string>
  <key>CFBundleName</key><string>ElectronDesk</string>
</dict></plist>"#;
        let zip = build_stored_zip(&[
            ("ElectronDesk.app/Contents/Info.plist", main_plist),
            ("ElectronDesk.app/Contents/Resources/app.asar", &asar),
        ]);

        let report =
            inspect_macos_app_zip_bytes("ElectronDesk.app.zip", &zip, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert!(report.has_electron_asar);
        assert_eq!(report.ipc_channels, vec!["workspace:open"]);

        let bundle = synthesize_from_macos_app_zip_bytes(
            "edesk",
            "ElectronDesk.app.zip",
            &zip,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(bundle.target.endpoints.len(), 1);
        assert_eq!(bundle.target.endpoints[0].command_path, "workspace open");
    }

    #[test]
    fn semver_normalization_and_url_host_filtering() {
        assert_eq!(normalize_semver_version("7.4b4"), "7.4.0-b4");
        assert_eq!(normalize_semver_version("2.8"), "2.8.0");
        assert_eq!(normalize_semver_version("v3.1.4"), "3.1.4");
        assert_eq!(normalize_semver_version("1.0 (123)"), "1.0.0");
        assert_eq!(normalize_semver_version("not-a-version"), "0.1.0");

        let asar = build_test_asar(&[(
            "src/net.js",
            br#"
                ipcMain.handle('net:ping', () => 'ok');
                const bad1 = 'http://.';
                const bad2 = 'https://x-access-token';
                const bad3 = 'https://api.example.com/v1/test';
                const good = 'https://api.usebruno.com/v1/collections';
            "#,
        )]);
        let report =
            inspect_electron_asar_bytes("app.asar", &asar, PolicyMode::AuthorizedDeep).unwrap();
        assert!(report.api_routes.iter().any(|u| u.contains("api.usebruno.com")));
        assert!(!report.api_routes.iter().any(|u| u == "http://." || u == "https://x-access-token"));
        let bundle =
            synthesize_from_asar_bytes("net", "app.asar", &asar, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert!(bundle.target.extra_origins.contains(&"https://api.usebruno.com".to_string()));
        assert!(!bundle.target.extra_origins.iter().any(|u| u.contains("example.com")));
    }

    fn build_minimal_pe(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 0x80];
        out[0] = b'M';
        out[1] = b'Z';
        // e_lfanew at 0x3c -> 0x40
        out[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        out[0x40..0x44].copy_from_slice(b"PE\0\0");
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn native_binary_format_detection_covers_elf_pe_macho() {
        assert_eq!(detect_native_binary_format(b"\x7fELF\x02\x01\x01\x00"), Some("elf"));
        assert_eq!(detect_native_binary_format(&build_minimal_pe(b"")), Some("pe"));
        // Invalid MZ without PE\0\0 signature
        let mut bad_mz = vec![0u8; 0x80];
        bad_mz[0..2].copy_from_slice(b"MZ");
        bad_mz[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        assert_eq!(detect_native_binary_format(&bad_mz), None);

        // All 6 Mach-O magics (32/64-bit BE/LE + universal fat BE/LE)
        for magic in [
            0xfeed_faceu32,
            0xcefa_edfeu32,
            0xfeed_facfu32,
            0xcffa_edfeu32,
            0xcafe_babeu32,
            0xbeba_fecau32,
        ] {
            let mut buf = magic.to_be_bytes().to_vec();
            buf.extend_from_slice(&[0u8; 16]);
            assert_eq!(detect_native_binary_format(&buf), Some("macho"));
        }

        assert_eq!(detect_native_binary_format(b"not a binary"), None);
        assert_eq!(detect_native_binary_format(b"ELF"), None);
    }

    #[test]
    fn native_binary_inspection_enforces_clean_room_policy() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(b"\0/api/health\0");
        let err = inspect_native_binary_bytes("app", &elf, PolicyMode::CleanRoom).unwrap_err();
        assert_eq!(err.kind, ErrorKind::PolicyDenied);

        let err2 =
            synthesize_from_native_binary_bytes("app", "app", &elf, PolicyMode::CleanRoom)
                .unwrap_err();
        assert_eq!(err2.kind, ErrorKind::PolicyDenied);
    }

    #[test]
    fn native_binary_elf_extracts_go_packed_rest_routes_and_filters_noise() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(
            b"\0http://127.0.0.1:8384\0\
            /rest/db/completion/rest/db/remoteneed/rest/system/status/rest/config/folders/:id/rest/debug/heapprofShutting\0\
            /rest/debug/fileHost\0\
            /rest/config/defaults/deviceAccess-Control-Allow-Methods\0\
            https://go.dev/doc/godebug\0\
            https://www.w3.org/2000/svg\0\
            https://mozilla.org/MPL/2.0/\0\
            https://github.com/syncthing/syncthing/issues/123\0\
            http://192.0.2.42:8443\0\
            https://data.syncthing.net/newdata\0",
        );

        let report =
            inspect_native_binary_bytes("syncthing", &elf, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.format, "elf");
        assert!(report.origins.contains(&"http://127.0.0.1:8384".to_string()));
        assert!(report.origins.contains(&"https://data.syncthing.net".to_string()));
        assert!(!report.origins.iter().any(|o| o.contains("go.dev") || o.contains("w3.org") || o.contains("mozilla.org") || o.contains("github.com") || o.contains("192.0.2.42")));

        assert!(report.endpoints.contains(&"/rest/db/completion".to_string()));
        assert!(report.endpoints.contains(&"/rest/db/remoteneed".to_string()));
        assert!(report.endpoints.contains(&"/rest/system/status".to_string()));
        assert!(report.endpoints.contains(&"/rest/config/folders/{id}".to_string()));
        assert!(report.endpoints.contains(&"/rest/debug/heapprof".to_string()));
        assert!(report.endpoints.contains(&"/rest/debug/file".to_string()));
        assert!(report.endpoints.contains(&"/rest/config/defaults/device".to_string()));

        let bundle = synthesize_from_native_binary_bytes(
            "syncthing",
            "syncthing",
            &elf,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(bundle.target.kind, TargetKind::Desktop);
        assert_eq!(bundle.target.base_url, "http://127.0.0.1:8384");
        assert!(bundle.target.endpoints.iter().any(|e| {
            e.path_template == "/rest/config/folders/{id}"
                && e.params
                    .iter()
                    .any(|p| p.location == ParamLocation::Path && p.cli_flag == "--id" && p.required)
        }));

        let spec = compile_target_to_clispec(&bundle.target);
        let validation = validate_clispec(&spec);
        assert_eq!(validation.score, 100, "findings: {:?}", validation.findings);
    }

    #[test]
    fn native_binary_pe_extracts_rest_api_and_synthesizes_100_clispec() {
        let pe = build_minimal_pe(
            b"\0http://127.0.0.1:8090\0\
            /api/health\0\
            /api/backups/upload\0\
            /api/collections/{collection}/records/{id}\0\
            /api/settings/test/s3\0\
            /api/LOGINPLAINlabel\0\
            https://api.pocketbase.io/v1/releases\0\
            http://example.com/upload\0\
            https://schemas.xmlsoap.org/soap/envelope/\0",
        );

        let report =
            inspect_native_binary_bytes("pocketbase.exe", &pe, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.format, "pe");
        assert!(report.endpoints.contains(&"/api/health".to_string()));
        assert!(report.endpoints.contains(&"/api/backups/upload".to_string()));
        assert!(report
            .endpoints
            .contains(&"/api/collections/{collection}/records/{id}".to_string()));
        assert!(report.endpoints.contains(&"/api/settings/test/s3".to_string()));
        assert!(report.endpoints.contains(&"/v1/releases".to_string()));
        assert!(!report.endpoints.iter().any(|e| e.contains("LOGINPLAIN")));

        let bundle = synthesize_from_native_binary_bytes(
            "pocketbase",
            "pocketbase.exe",
            &pe,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        let spec = compile_target_to_clispec(&bundle.target);
        let validation = validate_clispec(&spec);
        assert_eq!(validation.score, 100, "findings: {:?}", validation.findings);
    }

    #[test]
    fn macos_app_zip_extracts_web_api_routes_from_macho_executable() {
        let main_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>io.example.NativeSync</string>
  <key>CFBundleName</key><string>NativeSync</string>
  <key>CFBundleShortVersionString</key><string>1.2.3</string>
  <key>CFBundleExecutable</key><string>NativeSync</string>
</dict></plist>"#;

        let mut macho = 0xcffa_edfeu32.to_be_bytes().to_vec();
        macho.extend_from_slice(
            b"\0https://api.nativesync.dev/v1/workspaces\0\
            /api/v1/sync/status\0\
            /v1/feedH\0\
            /v1/liceH\0\
            http://ocsp.apple.com/ocsp03-applerootca0\0",
        );

        let zip = build_stored_zip(&[
            ("NativeSync.app/Contents/Info.plist", main_plist),
            ("NativeSync.app/Contents/MacOS/NativeSync", &macho),
        ]);

        let report =
            inspect_macos_app_zip_bytes("NativeSync.app.zip", &zip, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert!(report.api_routes.contains(&"/v1/workspaces".to_string()));
        assert!(report.api_routes.contains(&"/api/v1/sync/status".to_string()));
        assert!(report
            .api_routes
            .contains(&"https://api.nativesync.dev".to_string()));
        assert!(!report.api_routes.iter().any(|r| r.contains("feedH") || r.contains("liceH") || r.contains("apple.com")));

        let bundle = synthesize_from_macos_app_zip_bytes(
            "nativesync",
            "NativeSync.app.zip",
            &zip,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        let cmds: Vec<&str> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| e.command_path.as_str())
            .collect();
        assert_eq!(cmds, vec!["sync status", "workspaces get"]);
        assert_eq!(
            bundle.target.extra_origins,
            vec!["https://api.nativesync.dev".to_string()]
        );

        let spec = compile_target_to_clispec(&bundle.target);
        let validation = validate_clispec(&spec);
        assert_eq!(validation.score, 100, "findings: {:?}", validation.findings);
    }

    #[test]
    fn structured_bplist00_dict_extracts_bundle_metadata_and_url_schemes() {
        // Build a real Apple bplist00 with a top-level 0xD dict (keys followed by values)
        // plus nested CFBundleURLTypes -> array -> dict -> CFBundleURLSchemes -> array -> string.
        let mut out = b"bplist00".to_vec();
        let mut offsets: Vec<u8> = Vec::new();
        let push_str = |buf: &mut Vec<u8>, offs: &mut Vec<u8>, s: &str| {
            offs.push(buf.len() as u8);
            let b = s.as_bytes();
            if b.len() < 15 {
                buf.push(0x50 | (b.len() as u8));
            } else {
                buf.push(0x5F);
                buf.push(0x10);
                buf.push(b.len() as u8);
            }
            buf.extend_from_slice(b);
        };

        // Object 0: top-level dict with 4 entries:
        // keys: 1, 2, 3, 4 ; values: 5, 6, 7, 8
        offsets.push(out.len() as u8);
        out.extend_from_slice(&[0xD4, 1, 2, 3, 4, 5, 6, 7, 8]);
        // Keys (1..=4)
        push_str(&mut out, &mut offsets, "CFBundleName");
        push_str(&mut out, &mut offsets, "CFBundleIdentifier");
        push_str(&mut out, &mut offsets, "CFBundleShortVersionString");
        push_str(&mut out, &mut offsets, "CFBundleURLTypes");
        // Values (5..=7)
        push_str(&mut out, &mut offsets, "AltTab");
        push_str(&mut out, &mut offsets, "com.lwouis.alt-tab-macos");
        push_str(&mut out, &mut offsets, "11.11.0");
        // Object 8: array [9]
        offsets.push(out.len() as u8);
        out.extend_from_slice(&[0xA1, 9]);
        // Object 9: dict {10: 11}
        offsets.push(out.len() as u8);
        out.extend_from_slice(&[0xD1, 10, 11]);
        // Object 10: "CFBundleURLSchemes"
        push_str(&mut out, &mut offsets, "CFBundleURLSchemes");
        // Object 11: array [12]
        offsets.push(out.len() as u8);
        out.extend_from_slice(&[0xA1, 12]);
        // Object 12: "com.lwouis.alt-tab-macos"
        push_str(&mut out, &mut offsets, "com.lwouis.alt-tab-macos");

        let offset_table_start = out.len() as u64;
        out.extend_from_slice(&offsets);
        out.extend_from_slice(&[0u8; 6]);
        out.push(1); // offset_size
        out.push(1); // ref_size
        out.extend_from_slice(&(offsets.len() as u64).to_be_bytes());
        out.extend_from_slice(&0u64.to_be_bytes()); // top_object
        out.extend_from_slice(&offset_table_start.to_be_bytes());

        let zip = build_stored_zip(&[("AltTab.app/Contents/Info.plist", &out)]);
        let report =
            inspect_macos_app_zip_bytes("AltTab.app.zip", &zip, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(report.app_name.as_deref(), Some("AltTab"));
        assert_eq!(report.bundle_id.as_deref(), Some("com.lwouis.alt-tab-macos"));
        assert_eq!(report.version.as_deref(), Some("11.11.0"));
        assert_eq!(report.url_schemes, vec!["com.lwouis.alt-tab-macos"]);
    }

    #[test]
    fn rust_elf_extracts_templated_actix_routes_prioritizes_loopback_and_preserves_param_names() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(
            b"\0http://atelierbram.github.io/theme\0\
            http://localhost:11434/api/embed\0\
            http://localhost:7700\0\
            https://huggingface.couser-agentauthorization\0\
            /indexes/{index_uid}/documents/fetch\0\
            /indexes/{index_uid}/facet-search\0\
            /{index_uid}/documents\0\
            /v1/embeddingsFound\0\
            /api/searchSearch\0\
            /v1/rerankrerank-english-v3.0cannot\0",
        );

        let report =
            inspect_native_binary_bytes("meilisearch-linux-amd64", &elf, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert!(report.origins.contains(&"http://localhost:7700".to_string()));
        assert!(report.origins.contains(&"http://localhost:11434".to_string()));
        assert!(!report.origins.iter().any(|o| o.contains("github.io") || o.contains("couser-agent")));

        assert!(report.endpoints.contains(&"/indexes/{index_uid}/documents/fetch".to_string()));
        assert!(report.endpoints.contains(&"/indexes/{index_uid}/facet-search".to_string()));
        assert!(report.endpoints.contains(&"/{index_uid}/documents".to_string()));
        assert!(report.endpoints.contains(&"/v1/embeddings".to_string()));
        assert!(report.endpoints.contains(&"/api/search".to_string()));
        assert!(!report.endpoints.iter().any(|e| e.contains("0cannot") || e.contains("Found")));

        let bundle = synthesize_from_native_binary_bytes(
            "meilisearch-cli",
            "meilisearch-linux-amd64",
            &elf,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        // Loopback port 7700 must be prioritized over 11434 and third-party URLs.
        assert_eq!(bundle.target.base_url, "http://localhost:7700");
        // Path param name must preserve raw placeholder `index_uid` while cli_flag is kebab-case.
        let fetch_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/indexes/{index_uid}/documents/fetch")
            .expect("missing fetch endpoint");
        assert!(fetch_ep.params.iter().any(|p| {
            p.location == ParamLocation::Path
                && p.name == "index_uid"
                && p.cli_flag == "--index-uid"
                && p.required
        }));

        let spec = compile_target_to_clispec(&bundle.target);
        assert_eq!(validate_clispec(&spec).score, 100);
    }

    #[test]
    fn go_pe_extracts_non_api_templated_routes_and_rejects_glued_hosts_and_symbols() {
        let pe = build_minimal_pe(
            b"\0http://127.0.0.1application\0\
            http://169.254.169.254/latest/meta-data\0\
            http://crl.certigna.fr/ca.crl\0\
            http://ocsp.accv.es0\0\
            http://local-tailscaled.sockhpke\0\
            https://accounts.google.comerror\0\
            https://check-proxy-existence.comoauth2\0\
            https://caddyserver.com/docs\0\
            /api/log.Error\0\
            /v2/DV90loading\0\
            /api/downloaddownload\0\
            /application/{id}/message\0\
            /client/{id}/elevate\0\
            /plugin/{id}/enable\0",
        );

        let report =
            inspect_native_binary_bytes("gotify-windows-amd64.exe", &pe, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(report.origins, vec!["https://caddyserver.com".to_string()]);
        assert!(report.endpoints.contains(&"/api/download".to_string()));
        assert!(report.endpoints.contains(&"/application/{id}/message".to_string()));
        assert!(report.endpoints.contains(&"/client/{id}/elevate".to_string()));
        assert!(report.endpoints.contains(&"/plugin/{id}/enable".to_string()));
        assert!(!report.endpoints.iter().any(|e| {
            e.contains("log.Error") || e.contains("DV90") || e.contains("downloaddownload")
        }));

        let bundle = synthesize_from_native_binary_bytes(
            "caddy-cli",
            "caddy.exe",
            &pe,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "https://caddyserver.com");
        let spec = compile_target_to_clispec(&bundle.target);
        assert_eq!(validate_clispec(&spec).score, 100);
    }

    #[test]
    fn macos_app_zip_filters_xml_plist_apple_dtd_origin() {
        let xml_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>org.p0deje.Maccy</string>
  <key>CFBundleName</key><string>Maccy</string>
  <key>CFBundleShortVersionString</key><string>2.8.0</string>
  <key>SUFeedURL</key><string>https://raw.githubusercontent.com/p0deje/Maccy/master/appcast.xml</string>
</dict></plist>"#;

        let zip = build_stored_zip(&[("Maccy.app/Contents/Info.plist", xml_plist)]);
        let report =
            inspect_macos_app_zip_bytes("Maccy.app.zip", &zip, PolicyMode::AuthorizedDeep).unwrap();
        assert!(!report.api_routes.iter().any(|r| r.contains("apple.com")));
        assert!(report
            .api_routes
            .iter()
            .any(|r| r.contains("raw.githubusercontent.com")));
    }

    #[test]
    fn native_elf_discovers_nats_monitoring_routes_and_synthesizes_cleanly() {
        let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        elf.extend_from_slice(&[0u8; 56]);
        // Simulate Go packed `.rodata` monitoring routes + standalone NUL-terminated routes
        // plus false-positive traps (`/jszip`, `pkg/metrics/counter.go`, `src/healthz`).
        elf.extend_from_slice(
            b"\0http://127.0.0.1:8222\0\
            /varz/connz/routez/gatewayz/leafz/subsz\0\
            /jsz\0/accountz\0/healthz\0/readyz\0/livez\0/metrics\0\
            /jszip\0pkg/metrics/counter.go\0src/healthz\0",
        );

        let report =
            inspect_native_binary_bytes("nats-server", &elf, PolicyMode::AuthorizedDeep).unwrap();
        for expected in [
            "/varz",
            "/connz",
            "/routez",
            "/gatewayz",
            "/leafz",
            "/subsz",
            "/jsz",
            "/accountz",
            "/healthz",
            "/readyz",
            "/livez",
            "/metrics",
        ] {
            assert!(
                report.endpoints.contains(&expected.to_string()),
                "missing monitoring route {expected} in {:?}",
                report.endpoints
            );
        }
        assert!(!report.endpoints.iter().any(|e| e.contains("jszip")));

        let bundle = synthesize_from_native_binary_bytes(
            "nats-cli",
            "nats-server",
            &elf,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "http://127.0.0.1:8222");
        assert!(bundle
            .target
            .endpoints
            .iter()
            .any(|e| e.command_path == "varz get" && e.path_template == "/varz"));
        assert!(bundle
            .target
            .endpoints
            .iter()
            .any(|e| e.command_path == "healthz get" && e.path_template == "/healthz"));
        let spec = compile_target_to_clispec(&bundle.target);
        let conf = validate_clispec(&spec);
        assert!(conf.valid, "clispec findings: {:#?}", conf.findings);
        assert_eq!(conf.score, 100);
    }

    #[test]
    fn native_binary_filters_go_bleed_pseudo_tlds_tarballs_and_social_hosts() {
        let pe = build_minimal_pe(
            b"\0https://api.realservice.io/v1/status\0\
            http://www.css\0http://www.hortcut\0http://www.icon\0\
            http://www.language\0http://www.style\0http://www.years\0\
            https://tuf-repo-cdn.sigstore.deverror\0\
            https://liberapay.com/project\0https://opencollective.com/project\0\
            https://paypal.me/dev\0https://patreon.com/dev\0https://ko-fi.com/dev\0\
            https://discord.gg/abc123\0https://t.me/channel\0https://reddit.com/r/app\0\
            https://twitter.com/app\0https://instagram.com/app\0https://threads.net/@app\0\
            https://stackoverflow.com/questions/1\0https://example.com/test\0\
            https://example.org/test\0https://choosealicense.com/licenses/mit\0\
            https://unlicense.org/\0https://lwn.net/Articles/1\0http://some.tld/x\0\
            https://in.appcenter.ms/logs\0https://cdn.jsdelivr.net/npm/pkg\0\
            https://openfontlicense.org/\0https://www.google-analytics.com/collect\0\
            https://metrics.cleaninsights.org/ci\0https://ftp.gnome.org/pub/app.tar.xz\0\
            https://download.qemu.org/qemu-9.0.tar.bz2\0https://www.gnupg.org/gnupg.tar.gz\0\
            https://codemirror.net/\0https://momentjs.com/\0https://unicode.org/\0\
            https://releases.realservice.io/pkg-1.0.tar.gz\0\
            https://releases.realservice.io/pkg-1.0.tgz\0\
            https://releases.realservice.io/pkg-1.0.zip\0\
            https://releases.realservice.io/pkg-1.0.dmg\0\
            /api/v1/annotations.protobytes\0\
            /api/v1/field_info.protoerror\0\
            /api/v1/itemsprotobytes\0\
            /api/v1/records-Access-Control-Allow-Origin\0",
        );

        let report =
            inspect_native_binary_bytes("service.exe", &pe, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.origins, vec!["https://api.realservice.io".to_string()]);
        assert!(report.endpoints.contains(&"/v1/status".to_string()));
        assert!(report.endpoints.contains(&"/api/v1/items".to_string()));
        assert!(report.endpoints.contains(&"/api/v1/records".to_string()));
        assert!(!report.endpoints.iter().any(|e| {
            e.contains("protobytes")
                || e.contains("protoerror")
                || e.contains("Access-Control")
                || e.contains(".tar")
                || e.contains(".tgz")
                || e.contains(".zip")
                || e.contains(".dmg")
        }));

        let bundle = synthesize_from_native_binary_bytes(
            "realservice-cli",
            "service.exe",
            &pe,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        let spec = compile_target_to_clispec(&bundle.target);
        assert_eq!(validate_clispec(&spec).score, 100);
    }

    #[test]
    fn electron_asar_splits_camelcase_ipc_channels_and_filters_vendor_noise() {
        let asar = build_test_asar(&[(
            "src/main.js",
            br#"
                ipcMain.handle('browserExtensionConnectorCloseSocket', () => {});
                ipcMain.handle('hardwareCryptoDeleteKey', () => {});
                ipcMain.handle('vault:openEntry', () => {});
                const doc1 = 'http://codemirror.net/doc/manual';
                const doc2 = 'http://momentjs.com/docs';
                const doc3 = 'https://unicode.org/reports/tr35';
                const donate = 'https://liberapay.com/keeweb';
                const tarball = 'https://downloads.keeweb.info/keeweb-1.18.tar.gz';
                const api = 'https://sync.keeweb.info/v1/vaults';
            "#,
        )]);

        let report =
            inspect_electron_asar_bytes("app.asar", &asar, PolicyMode::AuthorizedDeep).unwrap();
        assert!(report.api_routes.iter().any(|u| u.contains("sync.keeweb.info")));
        assert!(!report.api_routes.iter().any(|u| {
            u.contains("codemirror.net")
                || u.contains("momentjs.com")
                || u.contains("unicode.org")
                || u.contains("liberapay.com")
                || u.contains(".tar.gz")
        }));

        let bundle =
            synthesize_from_asar_bytes("keeweb", "app.asar", &asar, PolicyMode::AuthorizedDeep)
                .unwrap();
        let cmds: Vec<&str> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| e.command_path.as_str())
            .collect();
        assert!(
            cmds.contains(&"ipc browser-extension-connector-close-socket"),
            "expected kebab-case IPC command in {cmds:?}"
        );
        assert!(
            cmds.contains(&"ipc hardware-crypto-delete-key"),
            "expected kebab-case IPC command in {cmds:?}"
        );
        assert!(
            cmds.contains(&"vault open-entry"),
            "expected kebab-case grouped IPC command in {cmds:?}"
        );
        let spec = compile_target_to_clispec(&bundle.target);
        assert_eq!(validate_clispec(&spec).score, 100);
    }

    fn build_tar_header(name: &str, size: usize, typeflag: u8) -> [u8; 512] {
        let mut hdr = [0u8; 512];
        let name_bytes = name.as_bytes();
        let nlen = name_bytes.len().min(100);
        hdr[..nlen].copy_from_slice(&name_bytes[..nlen]);
        hdr[100..108].copy_from_slice(b"0000755\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let sz_octal = format!("{size:011o}\0");
        hdr[124..136].copy_from_slice(sz_octal.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let chksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let chk_str = format!("{chksum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk_str.as_bytes());
        hdr
    }

    fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let mut tar = Vec::new();
        for (name, data) in entries {
            if name.len() > 99 {
                let rec = format!("{} path={name}\n", name.len() + 7 + 2);
                // Recompute exact PAX length prefix including its own digit count
                let mut len = name.len() + 7 + 1;
                loop {
                    let s = format!("{len} path={name}\n");
                    if s.len() == len {
                        let pax_hdr = build_tar_header("PaxHeader", s.len(), b'x');
                        tar.extend_from_slice(&pax_hdr);
                        tar.extend_from_slice(s.as_bytes());
                        let pad = (512 - (s.len() % 512)) % 512;
                        tar.extend(std::iter::repeat_n(0u8, pad));
                        break;
                    }
                    len = s.len();
                }
                let _ = rec;
            }
            let hdr = build_tar_header(name, data.len(), b'0');
            tar.extend_from_slice(&hdr);
            tar.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            tar.extend(std::iter::repeat_n(0u8, pad));
        }
        tar.extend(std::iter::repeat_n(0u8, 1024));

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar).unwrap();
        enc.finish().unwrap()
    }

    fn build_minimal_jvm_class(utf8_strings: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xcafe_babe_u32.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // minor
        out.extend_from_slice(&61u16.to_be_bytes()); // major (Java 17)
        // Include 1 CONSTANT_Long (2 slots) + utf8_strings.len() entries => cp_count = 1 + 2 + utf8.len()
        let cp_count = (1 + 2 + utf8_strings.len()) as u16;
        out.extend_from_slice(&cp_count.to_be_bytes());
        // Slot 1 & 2: CONSTANT_Long (tag 5, 8 bytes payload, occupies 2 indices)
        out.push(5);
        out.extend_from_slice(&42u64.to_be_bytes());
        // Remaining slots: CONSTANT_Utf8 (tag 1)
        for s in utf8_strings {
            out.push(1);
            out.extend_from_slice(&(s.len() as u16).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        out
    }

    #[test]
    fn generic_zip_fallback_scans_embedded_pe_and_elf_binaries() {
        let pe = build_minimal_pe(
            b"\0http://127.0.0.1:8085\0\
            X-Gotify-Key\0\
            /application/{id}/message\0\
            /client/{id}/delete\0\
            /api/v1/health\0",
        );
        let zip = build_stored_zip(&[
            ("README.txt", b"Gotify server release"),
            ("gotify-windows-amd64.exe", &pe),
        ]);

        let report = inspect_macos_app_zip_bytes(
            "gotify-windows-amd64.zip",
            &zip,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(report.executable.as_deref(), Some("gotify-windows-amd64.exe"));
        assert!(report.api_routes.contains(&"/application/{id}/message".to_string()));
        assert!(report.api_routes.contains(&"/api/v1/health".to_string()));
        assert!(matches!(
            report.auth_detected,
            AuthFlow::ApiKey { ref name, .. } if name == "X-Gotify-Key"
        ));

        let bundle = synthesize_from_macos_app_zip_bytes(
            "gotify",
            "gotify-windows-amd64.zip",
            &zip,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "http://127.0.0.1:8085");
        assert!(matches!(
            bundle.target.auth,
            AuthFlow::ApiKey { ref name, ref env_var, .. }
            if name == "X-Gotify-Key" && env_var == "GOTIFY_API_KEY"
        ));
        let spec = compile_target_to_clispec(&bundle.target);
        assert_eq!(validate_clispec(&spec).score, 100);

        // Also verify generic `.zip` with an ELF binary
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(&[0u8; 56]);
        elf.extend_from_slice(b"\0https://api.rclone-sync.dev/v1/remotes\0/api/v1/sync/batch\0");
        let elf_zip = build_stored_zip(&[("bin/rclone", &elf)]);
        let elf_bundle = synthesize_from_macos_app_zip_bytes(
            "rclone",
            "rclone-linux.zip",
            &elf_zip,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert!(elf_bundle.target.endpoints.iter().any(|e| {
            e.path_template == "/api/v1/sync/batch" && e.method == "POST"
        }));
    }

    #[test]
    fn tar_gz_reader_scans_embedded_elf_and_pax_long_paths() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(&[0u8; 56]);
        elf.extend_from_slice(
            b"\0http://127.0.0.1:6333\0\
            api-key\0\
            /api/v1/collections/create\0\
            /api/v1/collections/{name}/delete\0\
            /metrics\0",
        );
        let long_path = format!(
            "qdrant-v1.12.0-x86_64-unknown-linux-gnu/{}/bin/qdrant",
            "very-long-release-subdirectory-segment".repeat(3)
        );
        let tgz = build_tar_gz(&[("README.md", b"Qdrant vector database"), (&long_path, &elf)]);

        let report =
            inspect_tar_gz_bytes("qdrant-linux.tar.gz", &tgz, PolicyMode::AuthorizedDeep).unwrap();
        assert!(report.api_routes.contains(&"/api/v1/collections/create".to_string()));
        assert!(report.api_routes.contains(&"/metrics".to_string()));
        assert!(matches!(
            report.auth_detected,
            AuthFlow::ApiKey { ref name, .. } if name == "api-key"
        ));

        let bundle = synthesize_from_tar_gz_bytes(
            "qdrant",
            "qdrant-linux.tar.gz",
            &tgz,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "http://127.0.0.1:6333");
        assert!(bundle.target.endpoints.iter().any(|e| {
            e.path_template == "/api/v1/collections/create" && e.method == "POST"
        }));
        assert!(bundle.target.endpoints.iter().any(|e| {
            e.path_template == "/api/v1/collections/{name}/delete"
                && e.method == "DELETE"
                && e.destructive
        }));
        let spec = compile_target_to_clispec(&bundle.target);
        assert_eq!(validate_clispec(&spec).score, 100);
    }

    #[test]
    fn unpacked_macos_app_directory_inspects_and_synthesizes() {
        let unique = format!(
            "cli-anything-test-app-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let app_dir = std::env::temp_dir().join(format!("{unique}.app"));
        let contents = app_dir.join("Contents");
        let macos = contents.join("MacOS");
        std::fs::create_dir_all(&macos).unwrap();

        let plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>io.example.UnpackedApp</string>
  <key>CFBundleName</key><string>UnpackedApp</string>
  <key>CFBundleShortVersionString</key><string>3.0.1</string>
  <key>CFBundleExecutable</key><string>UnpackedApp</string>
</dict></plist>"#;
        std::fs::write(contents.join("Info.plist"), plist).unwrap();

        let mut macho = 0xcffa_edfeu32.to_be_bytes().to_vec();
        macho.extend_from_slice(
            b"\0https://api.unpacked.dev/v1/notes\0\
            Authorization: Bearer\0\
            /api/v1/notes/create\0",
        );
        std::fs::write(macos.join("UnpackedApp"), &macho).unwrap();

        let report = inspect_macos_app_dir(&app_dir, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.app_name.as_deref(), Some("UnpackedApp"));
        assert_eq!(report.bundle_id.as_deref(), Some("io.example.UnpackedApp"));
        assert!(report.api_routes.contains(&"/api/v1/notes/create".to_string()));
        assert!(matches!(report.auth_detected, AuthFlow::BearerToken { .. }));

        let bundle =
            synthesize_from_macos_app_dir("unpacked", &app_dir, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert!(bundle.target.endpoints.iter().any(|e| {
            e.path_template == "/api/v1/notes/create" && e.method == "POST"
        }));
        let spec = compile_target_to_clispec(&bundle.target);
        assert_eq!(validate_clispec(&spec).score, 100);

        let _ = std::fs::remove_dir_all(&app_dir);
    }

    #[test]
    fn jvm_jar_extracts_class_constant_pool_utf8_routes_and_urls() {
        let class_bytes = build_minimal_jvm_class(&[
            "com/example/KarateRunner",
            "https://api.karate-service.io/v1/tests",
            "/api/v1/scenarios/run",
            "/api/v1/reports/{id}/delete",
            "X-API-Key",
        ]);
        let strings = parse_jvm_class_utf8_strings(&class_bytes);
        assert!(strings.contains(&"/api/v1/scenarios/run".to_string()));
        assert!(strings.contains(&"https://api.karate-service.io/v1/tests".to_string()));

        let jar = build_stored_zip(&[
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMain-Class: com.example.KarateRunner\r\n"),
            ("com/example/KarateRunner.class", &class_bytes),
        ]);

        let report =
            inspect_jvm_archive_bytes("karate.jar", &jar, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.format, "jvm-jar");
        assert!(report.origins.contains(&"https://api.karate-service.io".to_string()));
        assert!(report.endpoints.contains(&"/v1/tests".to_string()));
        assert!(report.endpoints.contains(&"/api/v1/scenarios/run".to_string()));
        assert!(report.endpoints.contains(&"/api/v1/reports/{id}/delete".to_string()));
        assert!(matches!(
            report.auth_detected,
            AuthFlow::ApiKey { ref name, .. } if name == "X-API-Key"
        ));

        let bundle = synthesize_from_jvm_archive_bytes(
            "karate",
            "karate.jar",
            &jar,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "https://api.karate-service.io");
        assert!(bundle.target.endpoints.iter().any(|e| {
            e.path_template == "/api/v1/scenarios/run" && e.method == "POST"
        }));
        let spec = compile_target_to_clispec(&bundle.target);
        assert_eq!(validate_clispec(&spec).score, 100);
    }

    #[test]
    fn pyinstaller_carchive_zlib_entries_are_scanned_in_pe_binaries() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;

        let script = b"BASE = 'https://api.pytool.io'\nROUTE = '/api/v1/jobs/submit'\nHDR = 'Authorization: Bearer'\n";
        let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
        zenc.write_all(script).unwrap();
        let compressed = zenc.finish().unwrap();

        let mut pe = build_minimal_pe(b"\0stub\0");
        let pkg_start = pe.len();
        let entry_pos = 0u32;
        pe.extend_from_slice(&compressed);

        let toc_off = (pe.len() - pkg_start) as u32;
        let name = b"main.py\0";
        let entry_len = (18 + name.len()) as u32;
        pe.extend_from_slice(&entry_len.to_be_bytes());
        pe.extend_from_slice(&entry_pos.to_be_bytes());
        pe.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
        pe.extend_from_slice(&(script.len() as u32).to_be_bytes());
        pe.push(1); // zlib compressed
        pe.push(b's'); // script
        pe.extend_from_slice(name);
        let toc_len = (pe.len() - pkg_start - toc_off as usize) as u32;

        // 88-byte PyInstaller v2.1+ cookie
        let pkg_len = (pe.len() - pkg_start + 88) as u32;
        pe.extend_from_slice(PYINSTALLER_MAGIC);
        pe.extend_from_slice(&pkg_len.to_be_bytes());
        pe.extend_from_slice(&toc_off.to_be_bytes());
        pe.extend_from_slice(&toc_len.to_be_bytes());
        pe.extend_from_slice(&312u32.to_be_bytes()); // pyvers
        pe.extend(std::iter::repeat_n(0u8, 64)); // pylibname

        let report =
            inspect_native_binary_bytes("pytool.exe", &pe, PolicyMode::AuthorizedDeep).unwrap();
        assert!(report.origins.contains(&"https://api.pytool.io".to_string()));
        assert!(report.endpoints.contains(&"/api/v1/jobs/submit".to_string()));
        assert!(matches!(report.auth_detected, AuthFlow::BearerToken { .. }));
    }

    #[test]
    fn native_auth_and_http_method_inference_cover_all_patterns() {
        // Test `/api/auth/signin` + HTTP methods (POST/PUT/PATCH/DELETE/GET)
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(&[0u8; 56]);
        elf.extend_from_slice(
            b"\0http://127.0.0.1:5230\0\
            /api/auth/signin\0\
            /api/v1/tokens/revoke\0\
            /api/v1/plugins/disable\0\
            /api/v1/items/batch\0\
            /api/v1/files/upload\0\
            /api/v1/users/create\0\
            /api/v1/users/{id}/update\0\
            /api/v1/users/{id}/replace\0\
            /api/v1/users/{id}/delete\0\
            /api/v1/status\0",
        );

        let bundle = synthesize_from_native_binary_bytes(
            "memos",
            "memos",
            &elf,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert!(matches!(
            bundle.target.auth,
            AuthFlow::BearerToken { ref env_var, refresh_url: Some(ref url) }
            if env_var == "MEMOS_TOKEN" && url == "http://127.0.0.1:5230/api/auth/signin"
        ));

        let method_of = |path: &str| -> (&str, bool) {
            let ep = bundle
                .target
                .endpoints
                .iter()
                .find(|e| e.path_template == path)
                .unwrap();
            (ep.method.as_str(), ep.destructive)
        };
        assert_eq!(method_of("/api/auth/signin"), ("POST", false));
        assert_eq!(method_of("/api/v1/tokens/revoke"), ("POST", true));
        assert_eq!(method_of("/api/v1/plugins/disable"), ("POST", true));
        assert_eq!(method_of("/api/v1/items/batch"), ("POST", false));
        assert_eq!(method_of("/api/v1/files/upload"), ("POST", false));
        assert_eq!(method_of("/api/v1/users/create"), ("POST", false));
        assert_eq!(method_of("/api/v1/users/{id}/update"), ("PATCH", false));
        assert_eq!(method_of("/api/v1/users/{id}/replace"), ("PUT", false));
        assert_eq!(method_of("/api/v1/users/{id}/delete"), ("DELETE", true));
        assert_eq!(method_of("/api/v1/status"), ("GET", false));

        // Test HTTP Basic auth
        let mut basic_elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        basic_elf.extend_from_slice(&[0u8; 56]);
        basic_elf.extend_from_slice(b"\0Authorization: Basic\0/api/v1/ping\0");
        let basic_rep =
            inspect_native_binary_bytes("traefik", &basic_elf, PolicyMode::AuthorizedDeep).unwrap();
        assert!(matches!(basic_rep.auth_detected, AuthFlow::BasicAuth { .. }));

        // Test OAuth2 auth
        let mut oauth_elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        oauth_elf.extend_from_slice(&[0u8; 56]);
        oauth_elf.extend_from_slice(
            b"\0https://auth.example-app.dev/oauth/authorize\0/v1/oauth/authorize\0/v1/oauth/token\0",
        );
        let oauth_rep =
            inspect_native_binary_bytes("gh", &oauth_elf, PolicyMode::AuthorizedDeep).unwrap();
        assert!(matches!(oauth_rep.auth_detected, AuthFlow::OAuth2Pkce { .. }));
    }

    #[test]
    fn rodata_bleed_rust_paths_noise_and_localhost_deprioritization() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(&[0u8; 56]);
        elf.extend_from_slice(
            b"\0http://localhost:1420\0\
            http://localhost:4317\0\
            http://localhost:4646\0\
            http://localhost:11434\0\
            https://api.myservice.io/v1/widgets\0\
            https://learn.microsoft.com/rest/api/storageservices/get-blob\0\
            https://swagger.io/specification/\0\
            https://fishshell.com/docs/current/\0\
            /rest/api/storageservices/put-blob\0\
            /api/v1/log/entries\0\
            /api/2.0The\0\
            /api/v1/mod.rsCannot\0\
            /api/src/router.rs\0\
            /api/v1/statusThe\0",
        );

        let report =
            inspect_native_binary_bytes("gh-cli", &elf, PolicyMode::AuthorizedDeep).unwrap();
        assert!(report.origins.contains(&"https://api.myservice.io".to_string()));
        assert!(!report.origins.iter().any(|o| {
            o.contains("microsoft.com") || o.contains("swagger.io") || o.contains("fishshell.com")
        }));
        assert!(report.endpoints.contains(&"/api/2.0".to_string()));
        assert!(report.endpoints.contains(&"/api/v1/status".to_string()));
        assert!(!report.endpoints.iter().any(|e| {
            e.contains("storageservices")
                || e.contains("/log/entries")
                || e.contains("mod.rs")
                || e.contains(".rs")
                || e.contains("2.0The")
                || e.contains("statusThe")
        }));

        // Verify base_url deprioritizes Vite (:1420), OTLP (:4317), Nomad (:4646), Ollama (:11434)
        let bundle = synthesize_from_native_binary_bytes(
            "myservice",
            "gh-cli",
            &elf,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "https://api.myservice.io");

        // Verify Rekor binary itself KEEPS `/api/v1/log/entries`
        let rekor_report =
            inspect_native_binary_bytes("rekor-server", &elf, PolicyMode::AuthorizedDeep).unwrap();
        assert!(rekor_report.endpoints.contains(&"/api/v1/log/entries".to_string()));
    }

    fn build_ustar_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, data) in entries {
            let mut hdr = [0u8; 512];
            let name_bytes = name.as_bytes();
            hdr[..name_bytes.len()].copy_from_slice(name_bytes);
            hdr[100..108].copy_from_slice(b"0000755\0");
            let size_oct = format!("{:011o}\0", data.len());
            hdr[124..136].copy_from_slice(size_oct.as_bytes());
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            tar.extend_from_slice(&hdr);
            tar.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            tar.extend(std::iter::repeat_n(0u8, pad));
        }
        tar.extend_from_slice(&[0u8; 1024]);
        tar
    }

    fn gzip_compress(data: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn build_ar_archive(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        for (name, data) in members {
            let mut hdr = [b' '; 60];
            let name_bytes = name.as_bytes();
            hdr[..name_bytes.len().min(16)].copy_from_slice(&name_bytes[..name_bytes.len().min(16)]);
            let sz = format!("{}", data.len());
            hdr[48..48 + sz.len()].copy_from_slice(sz.as_bytes());
            hdr[58] = b'`';
            hdr[59] = b'\n';
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            if data.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    fn build_newc_cpio(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (idx, (name, data)) in entries.iter().enumerate() {
            let mut name_nul = name.as_bytes().to_vec();
            name_nul.push(0);
            let hdr = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                idx + 1,
                0o100755u32,
                0u32,
                0u32,
                1u32,
                0u32,
                data.len(),
                0u32,
                0u32,
                0u32,
                0u32,
                name_nul.len(),
                0u32
            );
            assert_eq!(hdr.len(), 110);
            out.extend_from_slice(hdr.as_bytes());
            out.extend_from_slice(&name_nul);
            let name_pad = (4 - ((110 + name_nul.len()) % 4)) % 4;
            out.extend(std::iter::repeat_n(0u8, name_pad));
            out.extend_from_slice(data);
            let data_pad = (4 - (data.len() % 4)) % 4;
            out.extend(std::iter::repeat_n(0u8, data_pad));
        }
        let trailer = b"TRAILER!!!\0";
        let hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            0u32, 0u32, 0u32, 0u32, 1u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, trailer.len(), 0u32
        );
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(trailer);
        let pad = (4 - ((110 + trailer.len()) % 4)) % 4;
        out.extend(std::iter::repeat_n(0u8, pad));
        out
    }

    fn build_rpm_header(nindex: u32, data: &[u8], align_8: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"\x8e\xad\xe8\x01");
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&nindex.to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend(std::iter::repeat_n(0u8, (nindex as usize) * 16));
        out.extend_from_slice(data);
        if align_8 {
            let pad = (8 - (out.len() % 8)) % 8;
            out.extend(std::iter::repeat_n(0u8, pad));
        }
        out
    }

    #[test]
    fn deb_ar_and_data_tar_gz_extracts_elf_routes_and_synthesizes() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(&[0u8; 56]);
        elf.extend_from_slice(
            b"\0https://api.debapp.io\0/api/v1/projects\0/api/v1/projects/{id}\0__cmd__open_workspace\0",
        );

        let control_tar = build_ustar_archive(&[(
            "./control",
            b"Package: debapp\nVersion: 1.2.3\nHomepage: https://debapp.io\n",
        )]);
        let control_tar_gz = gzip_compress(&control_tar);
        let data_tar = build_ustar_archive(&[("./usr/bin/debapp", &elf)]);
        let data_tar_gz = gzip_compress(&data_tar);

        let deb = build_ar_archive(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &control_tar_gz),
            ("data.tar.gz", &data_tar_gz),
        ]);

        // CleanRoom is refused
        let err = inspect_deb_bytes("debapp.deb", &deb, PolicyMode::CleanRoom).unwrap_err();
        assert_eq!(err.kind, ErrorKind::PolicyDenied);

        let report = inspect_deb_bytes("debapp.deb", &deb, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.format, "deb");
        assert!(report.origins.contains(&"https://api.debapp.io".to_string()));
        assert!(report.endpoints.contains(&"/api/v1/projects".to_string()));
        assert!(report.tauri_commands.contains(&"open_workspace".to_string()));

        let bundle =
            synthesize_from_deb_bytes("debapp", "debapp.deb", &deb, PolicyMode::AuthorizedDeep)
                .unwrap();
        let spec = compile_target_to_clispec(&bundle.target);
        assert!(validate_clispec(&spec).valid);
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.command_path == "tauri open-workspace")
        );
    }

    #[test]
    fn rpm_lead_headers_and_gzip_newc_cpio_extracts_elf_and_synthesizes() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(&[0u8; 56]);
        elf.extend_from_slice(
            b"\0https://api.rpmtool.dev\0/api/v2/builds\0/api/v2/builds/{build_id}\0Authorization: Bearer\0",
        );

        let cpio = build_newc_cpio(&[("./usr/bin/rpmtool", &elf)]);
        let cpio_gz = gzip_compress(&cpio);

        let mut rpm = vec![0u8; 96];
        rpm[0..4].copy_from_slice(b"\xed\xab\xee\xdb");
        // Signature header with odd data size (5 bytes) to exercise 8-byte alignment padding
        rpm.extend_from_slice(&build_rpm_header(1, b"sig01", true));
        // Main header
        rpm.extend_from_slice(&build_rpm_header(1, b"rpmtool", false));
        rpm.extend_from_slice(&cpio_gz);

        let report = inspect_rpm_bytes("rpmtool.rpm", &rpm, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.format, "rpm");
        assert!(report.origins.contains(&"https://api.rpmtool.dev".to_string()));
        assert!(report.endpoints.contains(&"/api/v2/builds".to_string()));
        assert!(matches!(report.auth_detected, AuthFlow::BearerToken { .. }));

        let bundle =
            synthesize_from_rpm_bytes("rpmtool", "rpmtool.rpm", &rpm, PolicyMode::AuthorizedDeep)
                .unwrap();
        let spec = compile_target_to_clispec(&bundle.target);
        assert!(validate_clispec(&spec).valid);
        assert_eq!(bundle.target.base_url, "https://api.rpmtool.dev");
    }

    #[test]
    fn appimage_elf_plus_squashfs_zlib_recovers_routes_and_tauri_ipc() {
        let mut appimage = b"\x7fELF\x02\x01\x01\x00".to_vec();
        appimage.extend_from_slice(&[0u8; 120]);
        // SquashFS Type 2 magic `hsqs`
        appimage.extend_from_slice(b"hsqs");
        appimage.extend_from_slice(&[0u8; 32]);

        let frontend_js = br#"
            window.__TAURI_INTERNALS__.invoke("export_diagram", { format: "svg" });
            const res = await invoke("load_canvas");
            fetch("https://api.canvasapp.io/api/v1/boards");
        "#;
        let desktop_entry = b"[Desktop Entry]\nName=CanvasApp\nExec=canvasapp\n";
        appimage.extend_from_slice(&zlib_compress(frontend_js));
        appimage.extend_from_slice(&[0u8; 16]);
        appimage.extend_from_slice(&zlib_compress(desktop_entry));

        let report = inspect_appimage_bytes(
            "CanvasApp.AppImage",
            &appimage,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(report.format, "appimage");
        assert!(report.origins.contains(&"https://api.canvasapp.io".to_string()));
        assert!(report.endpoints.contains(&"/api/v1/boards".to_string()));
        assert!(report.tauri_commands.contains(&"export_diagram".to_string()));
        assert!(report.tauri_commands.contains(&"load_canvas".to_string()));

        let bundle = synthesize_from_appimage_bytes(
            "canvasapp",
            "CanvasApp.AppImage",
            &appimage,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        let spec = compile_target_to_clispec(&bundle.target);
        assert!(validate_clispec(&spec).valid);
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.command_path == "tauri export-diagram")
        );
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.command_path == "tauri load-canvas")
        );
    }

    #[test]
    fn dmg_koly_trailer_and_zlib_blocks_recover_plist_routes_and_tauri() {
        let info_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>StudioMac</string>
  <key>CFBundleIdentifier</key><string>io.studiomac.desktop</string>
  <key>CFBundleShortVersionString</key><string>2.4.0</string>
  <key>CFBundleExecutable</key><string>StudioMac</string>
  <key>CFBundleURLSchemes</key><array><string>studiomac</string></array>
</dict></plist>"#;

        let macho_strings = b"\x00https://api.studiomac.io\x00/api/v1/sessions\x00__TAURI__\x00__cmd__render_scene\x00";

        let mut dmg = Vec::new();
        dmg.extend_from_slice(&zlib_compress(info_plist));
        dmg.extend_from_slice(&[0u8; 32]);
        dmg.extend_from_slice(&zlib_compress(macho_strings));
        dmg.extend_from_slice(&[0u8; 32]);

        // Append 512-byte Apple UDIF `koly` trailer
        let mut koly = [0u8; 512];
        koly[0..4].copy_from_slice(b"koly");
        koly[4..8].copy_from_slice(&4u32.to_be_bytes());
        koly[8..12].copy_from_slice(&512u32.to_be_bytes());
        dmg.extend_from_slice(&koly);

        let report =
            inspect_dmg_bytes("StudioMac.dmg", &dmg, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.app_name.as_deref(), Some("StudioMac"));
        assert_eq!(report.bundle_id.as_deref(), Some("io.studiomac.desktop"));
        assert_eq!(report.version.as_deref(), Some("2.4.0"));
        assert_eq!(report.url_schemes, vec!["studiomac".to_string()]);
        assert!(report.tauri_commands.contains(&"render_scene".to_string()));
        assert!(report.api_routes.contains(&"/api/v1/sessions".to_string()));

        let bundle = synthesize_from_dmg_bytes(
            "studiomac",
            "StudioMac.dmg",
            &dmg,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        let spec = compile_target_to_clispec(&bundle.target);
        assert!(validate_clispec(&spec).valid);
        assert_eq!(bundle.target.base_url, "macos-app://io.studiomac.desktop");
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.command_path == "tauri render-scene")
        );
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.command_path == "url open")
        );
    }

    #[test]
    fn tauri_elf_extracts_mangled_cmd_symbols_ipc_urls_and_embedded_gzip_frontend() {
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.extend_from_slice(&[0u8; 56]);
        // Mangled Rust #[tauri::command] symbol + plain symbol + Tauri v2 ipc://localhost URL
        elf.extend_from_slice(
            b"\0tauri::ipc\0_ZN6my_app19__cmd__open_project17h0123456789abcdefE\0__cmd__delete_item\0ipc://localhost/sync_cloud\0",
        );
        // Embedded gzip-compressed frontend JS bundle calling invoke(...)
        let embedded_js = br#"
            import { invoke } from "@tauri-apps/api/core";
            export const save = () => invoke("save_document", { path: "a.md" });
            export const info = () => __TAURI__.invoke('get_app_info');
        "#;
        elf.extend_from_slice(&gzip_compress(embedded_js));

        let report =
            inspect_native_binary_bytes("tauri-notes", &elf, PolicyMode::AuthorizedDeep).unwrap();
        assert!(report.tauri_commands.contains(&"open_project".to_string()));
        assert!(report.tauri_commands.contains(&"delete_item".to_string()));
        assert!(report.tauri_commands.contains(&"sync_cloud".to_string()));
        assert!(report.tauri_commands.contains(&"save_document".to_string()));
        assert!(report.tauri_commands.contains(&"get_app_info".to_string()));

        let bundle = synthesize_from_native_binary_bytes(
            "tauri-notes",
            "tauri-notes",
            &elf,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "tauri-ipc://tauri-notes");
        let spec = compile_target_to_clispec(&bundle.target);
        assert!(validate_clispec(&spec).valid);

        let cmd_paths: Vec<&str> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| e.command_path.as_str())
            .collect();
        assert!(cmd_paths.contains(&"tauri open-project"));
        assert!(cmd_paths.contains(&"tauri delete-item"));
        assert!(cmd_paths.contains(&"tauri sync-cloud"));
        assert!(cmd_paths.contains(&"tauri save-document"));
        assert!(cmd_paths.contains(&"tauri get-app-info"));
        // Verify destructive classification on `delete_item`
        let del_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "tauri delete-item")
            .unwrap();
        assert!(del_ep.destructive);
    }

    #[test]
    fn jvm_class_utf8_rejects_internal_java_class_and_pascalcase_api_descriptors() {
        assert_eq!(MAX_MACOS_ZIP_BINARY_BYTES, 512 * 1024 * 1024);

        let class_bytes = build_minimal_jvm_class(&[
            "org/h2/api/ErrorCode",
            "com/acme/api/UserService",
            "java/lang/Object",
            "javax/servlet/http/HttpServlet",
            "custom/pkg/api/QueryBuilder",
            "(Ljava/lang/String;)Lorg/h2/api/ErrorCode;",
            "https://api.acme-jvm.example/api/v1/datasets",
            "/api/v1/queries",
        ]);
        let jar = build_stored_zip(&[
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMain-Class: com.acme.Main\r\n"),
            ("com/acme/Main.class", &class_bytes),
        ]);

        let report =
            inspect_jvm_archive_bytes("acme.jar", &jar, PolicyMode::AuthorizedDeep).unwrap();
        assert!(
            report.endpoints.contains(&"/api/v1/queries".to_string()),
            "real REST route must be kept: {:?}",
            report.endpoints
        );
        assert!(
            !report.endpoints.iter().any(|e| {
                e.contains("ErrorCode")
                    || e.contains("UserService")
                    || e.contains("QueryBuilder")
                    || e.contains("HttpServlet")
            }),
            "JVM class descriptors must be rejected: {:?}",
            report.endpoints
        );
    }

    #[test]
    fn dmg_prefers_main_app_bundle_id_over_helper_agent_xpc_sub_bundles() {
        let helper_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>StudioMac Helper (Renderer)</string>
  <key>CFBundleIdentifier</key><string>io.studiomac.desktop.Helper.Renderer</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleExecutable</key><string>StudioMac Helper</string>
</dict></plist>"#;
        let agent_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>StudioMac Agent</string>
  <key>CFBundleIdentifier</key><string>io.studiomac.desktop.Agent</string>
</dict></plist>"#;
        let xpc_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>StudioMac XPC</string>
  <key>CFBundleIdentifier</key><string>io.studiomac.desktop.XPC</string>
</dict></plist>"#;
        let main_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>StudioMac</string>
  <key>CFBundleIdentifier</key><string>io.studiomac.desktop</string>
  <key>CFBundleShortVersionString</key><string>3.1.0</string>
  <key>CFBundleExecutable</key><string>StudioMac</string>
</dict></plist>"#;

        // Place Helper, Agent, and XPC plists BEFORE the main app Info.plist in the DMG stream.
        let mut dmg = Vec::new();
        dmg.extend_from_slice(helper_plist);
        dmg.extend_from_slice(b"\0\0");
        dmg.extend_from_slice(agent_plist);
        dmg.extend_from_slice(b"\0\0");
        dmg.extend_from_slice(xpc_plist);
        dmg.extend_from_slice(b"\0\0");
        dmg.extend_from_slice(main_plist);
        dmg.extend_from_slice(b"\0/api/v1/projects\0");
        let mut trailer = vec![0u8; 512];
        trailer[0..4].copy_from_slice(b"koly");
        dmg.extend_from_slice(&trailer);

        let report =
            inspect_dmg_bytes("StudioMac.dmg", &dmg, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.bundle_id.as_deref(), Some("io.studiomac.desktop"));
        assert_eq!(report.app_name.as_deref(), Some("StudioMac"));
        assert_eq!(report.version.as_deref(), Some("3.1.0"));
        assert_eq!(report.executable.as_deref(), Some("StudioMac"));
    }

    #[test]
    fn rodata_lowercase_bleed_trims_glued_go_rust_suffixes() {
        assert_eq!(trim_glued_binary_segment_suffix("tokenfailed"), Some("token"));
        assert_eq!(trim_glued_binary_segment_suffix("tokenssh"), Some("token"));
        assert_eq!(trim_glued_binary_segment_suffix("modelsmethod"), Some("models"));
        assert_eq!(trim_glued_binary_segment_suffix("querystartup"), Some("query"));
        assert_eq!(trim_glued_binary_segment_suffix("iamdatabase"), Some("iam"));
        assert_eq!(trim_glued_binary_segment_suffix("publicKeyinvalid"), Some("publicKey"));
        assert_eq!(trim_glued_binary_segment_suffix("logscore"), Some("logs"));
        // Hyphenated / underscored valid identifiers must remain intact.
        assert_eq!(trim_glued_binary_segment_suffix("http-method"), Some("http-method"));
        assert_eq!(trim_glued_binary_segment_suffix("is_invalid"), Some("is_invalid"));
    }

    #[test]
    fn web_bundle_tar_gz_synthesizes_routes() {
        use flate2::{Compression, write::GzEncoder};
        use std::io::Write as _;

        let js = br#"
            const API = "https://api.tiltdemo.dev";
            export async function listResources() {
                return fetch(`${API}/api/v1/resources`, { headers: { Authorization: "Bearer tok" } });
            }
            export async function triggerBuild(id) {
                return fetch(`${API}/api/v1/builds/${id}`, { method: "POST" });
            }
        "#;
        let mut tar = Vec::new();
        let mut hdr = [0u8; 512];
        let name = b"web-assets/static/js/main.chunk.js";
        hdr[..name.len()].copy_from_slice(name);
        hdr[100..108].copy_from_slice(b"0000644\0");
        let sz_oct = format!("{:011o}\0", js.len());
        hdr[124..136].copy_from_slice(sz_oct.as_bytes());
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(js);
        let pad = (512 - (js.len() % 512)) % 512;
        tar.extend(std::iter::repeat_n(0u8, pad));
        tar.extend(std::iter::repeat_n(0u8, 1024));

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar).unwrap();
        let gz = enc.finish().unwrap();

        let bundle = synthesize_from_tar_gz_bytes(
            "tiltdemo",
            "tilt.web-assets.tar.gz",
            &gz,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "https://api.tiltdemo.dev");
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.path_template.contains("/api/v1/resources")),
            "expected /api/v1/resources in {:?}",
            bundle.target.endpoints
        );
    }

    #[test]
    fn rpm_stripped_cpio_07070x_resolves_header_file_table() {
        // Minimal synthetic ELF containing a clean REST route.
        let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        elf.extend_from_slice(&[0u8; 56]);
        elf.extend_from_slice(b"\0https://api.rpmdemo.io\0/api/v1/albums\0Authorization: Bearer \0");

        // Build RPM lead (96 bytes) + empty sig header + main header with BASENAMES/DIRNAMES/DIRINDEXES/FILESIZES.
        let mut rpm = vec![0u8; 96];
        rpm[0..4].copy_from_slice(b"\xed\xab\xee\xdb");
        // Empty signature header (16 bytes, already 8-byte aligned).
        rpm.extend_from_slice(b"\x8e\xad\xe8\x01\0\0\0\0\0\0\0\0\0\0\0\0");

        // Main header store:
        //   0..4   FILESIZES  (u32 BE) = elf.len()
        //   4..8   DIRINDEXES (u32 BE) = 0
        //   8..16  BASENAMES  = "rpmdemo\0"
        //   16..25 DIRNAMES   = "/usr/bin/\0"
        let mut store = Vec::new();
        store.extend_from_slice(&u32::try_from(elf.len()).unwrap().to_be_bytes());
        store.extend_from_slice(&0u32.to_be_bytes());
        let base_off = store.len();
        store.extend_from_slice(b"rpmdemo\0");
        let dir_off = store.len();
        store.extend_from_slice(b"/usr/bin/\0");

        let mut main_hdr = Vec::new();
        main_hdr.extend_from_slice(b"\x8e\xad\xe8\x01\0\0\0\0");
        main_hdr.extend_from_slice(&4u32.to_be_bytes()); // nindex = 4
        main_hdr.extend_from_slice(&u32::try_from(store.len()).unwrap().to_be_bytes());
        for (tag, ttype, off, count) in [
            (1028u32, 4u32, 0u32, 1u32),
            (1116, 4, 4, 1),
            (1117, 8, u32::try_from(base_off).unwrap(), 1),
            (1118, 8, u32::try_from(dir_off).unwrap(), 1),
        ] {
            main_hdr.extend_from_slice(&tag.to_be_bytes());
            main_hdr.extend_from_slice(&ttype.to_be_bytes());
            main_hdr.extend_from_slice(&off.to_be_bytes());
            main_hdr.extend_from_slice(&count.to_be_bytes());
        }
        main_hdr.extend_from_slice(&store);
        rpm.extend_from_slice(&main_hdr);

        // Uncompressed stripped CPIO payload (`07070X00000000\0\0` + elf + 4-byte pad + TRAILER!!!).
        rpm.extend_from_slice(b"07070X00000000\0\0");
        rpm.extend_from_slice(&elf);
        let pad = (4 - (elf.len() % 4)) % 4;
        rpm.extend(std::iter::repeat_n(0u8, pad));
        let trailer_name = b"TRAILER!!!\0";
        let trailer_hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, trailer_name.len(), 0
        );
        rpm.extend_from_slice(trailer_hdr.as_bytes());
        rpm.extend_from_slice(trailer_name);

        let report = inspect_rpm_bytes("rpmdemo.rpm", &rpm, PolicyMode::AuthorizedDeep).unwrap();
        assert!(report.origins.iter().any(|o| o == "https://api.rpmdemo.io"));
        assert!(report.endpoints.iter().any(|e| e == "/api/v1/albums"));
    }

    #[test]
    fn ca_aia_hosts_are_deprioritized_in_native_base_url() {
        let origins = vec![
            "http://aia1.netlock.hu".to_string(),
            "http://crl.digicert.com".to_string(),
            "https://api.ente.io".to_string(),
        ];
        assert_eq!(
            select_native_base_url("ente", "ente.rpm", &origins),
            "https://api.ente.io"
        );
    }

    #[test]
    fn macos_pkg_xar_odc_cpio_synthesizes_routes() {
        use flate2::{Compression, write::{GzEncoder, ZlibEncoder}};
        use std::io::Write as _;

        // Minimal synthetic Mach-O binary containing an API origin and route.
        let mut macho = vec![0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01];
        macho.extend_from_slice(&[0u8; 56]);
        macho.extend_from_slice(
            b"\0https://api.pkgdemo.dev\0/api/v1/tunnels\0Authorization: Bearer \0",
        );

        // Build POSIX portable ASCII `odc` CPIO (`070707`, 76-byte header, no 4-byte padding).
        let name = b"./usr/local/bin/pkgdemo\0";
        let hdr = format!(
            "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
            0, 1, 0o100755, 0, 0, 1, 0, 0, name.len(), macho.len()
        );
        let trailer_name = b"TRAILER!!!\0";
        let trailer = format!(
            "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
            0, 0, 0, 0, 0, 1, 0, 0, trailer_name.len(), 0
        );
        let mut cpio = Vec::new();
        cpio.extend_from_slice(hdr.as_bytes());
        cpio.extend_from_slice(name);
        cpio.extend_from_slice(&macho);
        cpio.extend_from_slice(trailer.as_bytes());
        cpio.extend_from_slice(trailer_name);

        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        gz_enc.write_all(&cpio).unwrap();
        let payload_gz = gz_enc.finish().unwrap();

        let toc_xml = format!(
            "<xar><toc><file id=\"1\"><name>Payload</name><data><length>{}</length><offset>0</offset><size>{}</size></data></file></toc></xar>",
            payload_gz.len(),
            cpio.len()
        );
        let mut zlib_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        zlib_enc.write_all(toc_xml.as_bytes()).unwrap();
        let toc_comp = zlib_enc.finish().unwrap();

        let mut pkg = Vec::new();
        pkg.extend_from_slice(b"xar!");
        pkg.extend_from_slice(&28u16.to_be_bytes());
        pkg.extend_from_slice(&1u16.to_be_bytes());
        pkg.extend_from_slice(&(toc_comp.len() as u64).to_be_bytes());
        pkg.extend_from_slice(&(toc_xml.len() as u64).to_be_bytes());
        pkg.extend_from_slice(&1u32.to_be_bytes());
        pkg.extend_from_slice(&toc_comp);
        pkg.extend_from_slice(&payload_gz);

        let report =
            inspect_macos_pkg_bytes("pkgdemo.pkg", &pkg, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.format, "macos-pkg");
        assert!(report.origins.iter().any(|o| o == "https://api.pkgdemo.dev"));
        assert!(report.endpoints.iter().any(|e| e == "/api/v1/tunnels"));
    }

    #[test]
    fn tauri_markers_aligned_for_ipc_and_plugin_only_binaries() {
        let ipc_only = b"\x00tauri::ipc::Channel\x00invoke(\"sync_vault\")\x00";
        assert!(has_tauri_marker("tauri::ipc::Channel"));
        assert!(has_tauri_marker_bytes(ipc_only));
        let mut cmds = BTreeSet::new();
        assert!(scan_tauri_bytes(ipc_only, &mut cmds));
        assert!(cmds.contains("sync_vault"), "got: {cmds:?}");

        let plugin_only = b"\x00tauri_plugin_fs\x00invoke(\"read_notes\")\x00";
        assert!(has_tauri_marker("tauri_plugin_fs"));
        assert!(has_tauri_marker_bytes(plugin_only));
        let mut cmds2 = BTreeSet::new();
        assert!(scan_tauri_bytes(plugin_only, &mut cmds2));
        assert!(cmds2.contains("read_notes"), "got: {cmds2:?}");

        assert!(has_tauri_marker("tauri_runtime_wry"));
        assert!(has_tauri_marker_bytes(b"\x00tauri_runtime_wry\x00"));
    }
}
