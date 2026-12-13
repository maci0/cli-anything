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
use flate2::read::DeflateDecoder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::Read;
use std::sync::OnceLock;

/// Report from static inspection of an Electron `.asar` archive (`AuthorizedDeep`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsarReport {
    pub files: Vec<String>,
    pub ipc_channels: Vec<String>,
    pub api_routes: Vec<String>,
}

/// Summary of static inspection of a macOS `.app.zip` release archive (`AuthorizedDeep`).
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
    pub api_routes: Vec<String>,
    pub entries_count: usize,
}

/// Report from inspecting a persisted desktop project/data file (SQLite 3, JSON, TOML, XML/Plist).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedFormatReport {
    pub format: String,
    pub root_keys: Vec<String>,
    pub suggested_commands: Vec<String>,
}

/// Report from static inspection of a native binary (ELF, PE, or Mach-O) (`AuthorizedDeep`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeBinaryReport {
    pub format: String,
    pub origins: Vec<String>,
    pub endpoints: Vec<String>,
}

/// Maximum size of a single ASAR file entry scanned for IPC/API strings (8 MiB).
const MAX_ASAR_SCANNED_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum decompressed size for regular plist/sdef/text entries inside a macOS `.app.zip` (16 MiB).
const MAX_MACOS_ZIP_TEXT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum decompressed size for an embedded `app.asar` inside a macOS `.app.zip` (256 MiB).
const MAX_MACOS_ZIP_ASAR_BYTES: usize = 256 * 1024 * 1024;
/// Maximum decompressed size for a top-level Mach-O executable inside a macOS `.app.zip` (64 MiB).
const MAX_MACOS_ZIP_BINARY_BYTES: usize = 64 * 1024 * 1024;
/// Maximum byte slice scanned in a native ELF/PE/Mach-O binary (512 MiB).
const MAX_NATIVE_BINARY_SCAN_BYTES: usize = 512 * 1024 * 1024;
/// Maximum number of endpoints returned from a single native binary inspection.
const MAX_NATIVE_BINARY_ENDPOINTS: usize = 256;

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

/// Inspects a real macOS `.app.zip` release archive under `AuthorizedDeep` policy.
///
/// Parses the top-level `*.app/Contents/Info.plist` (XML plist or binary `bplist00`),
/// optional `*.app/Contents/Resources/*.sdef` AppleScript scripting dictionaries, optional
/// `*.app/Contents/Resources/app.asar` Electron archives, and (when neither `.sdef` nor `app.asar`
/// is present) top-level `*.app/Contents/MacOS/*` Mach-O executables for embedded web API routes.
pub fn inspect_macos_app_zip_bytes(
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<MacosAppReport, ToolError> {
    enforce_macos_app_zip_policy(policy)?;

    let entries = parse_macos_zip_entries(source_name, bytes)?;
    let entries_count = entries.len();

    let mut best_info_plist: Option<(usize, &MacosZipEntry<'_>)> = None;
    let mut sdef_entries: Vec<&MacosZipEntry<'_>> = Vec::new();
    let mut asar_entry: Option<&MacosZipEntry<'_>> = None;
    let mut macho_entries: Vec<(usize, &MacosZipEntry<'_>)> = Vec::new();

    for entry in &entries {
        let norm = normalize_zip_entry_name(&entry.name);
        if is_ignored_macos_zip_path(&norm) {
            continue;
        }
        let lower = norm.to_ascii_lowercase();
        if lower.ends_with(".app/contents/info.plist")
            && !is_nested_macos_subbundle(&lower)
        {
            let depth = norm.matches('/').count();
            if best_info_plist.is_none_or(|(d, _)| depth < d) {
                best_info_plist = Some((depth, entry));
            }
        } else if lower.ends_with(".sdef") && lower.contains(".app/contents/resources/") {
            sdef_entries.push(entry);
        } else if lower.ends_with(".app/contents/resources/app.asar")
            && !is_nested_macos_subbundle(&lower)
            && asar_entry.is_none()
        {
            asar_entry = Some(entry);
        } else if is_top_level_macos_executable_path(&norm, &lower) {
            let depth = norm.matches('/').count();
            macho_entries.push((depth, entry));
        }
    }

    if best_info_plist.is_none() && sdef_entries.is_empty() && asar_entry.is_none() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "'{source_name}' does not contain a recognized macOS .app bundle (missing *.app/Contents/Info.plist, .sdef, or app.asar)"
            ),
        )
        .with_hint("Provide a macOS .app.zip release archive containing <App>.app/Contents/Info.plist"));
    }

    let mut app_name: Option<String> = None;
    let mut bundle_id: Option<String> = None;
    let mut version: Option<String> = None;
    let mut executable: Option<String> = None;
    let mut url_schemes = BTreeSet::new();
    let mut api_routes = BTreeSet::new();

    if let Some((_, info_entry)) = best_info_plist {
        // Derive fallback app_name from `<App>.app/Contents/Info.plist`
        let norm = normalize_zip_entry_name(&info_entry.name);
        for seg in norm.split('/') {
            if let Some(stem) = seg.strip_suffix(".app")
                && !stem.is_empty()
            {
                app_name = Some(stem.to_string());
                break;
            }
        }

        if let Some(payload) = info_entry.data.as_deref() {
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
    }

    sdef_entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut sdef_files = Vec::new();
    let mut sdef_commands = BTreeSet::new();
    for entry in &sdef_entries {
        sdef_files.push(normalize_zip_entry_name(&entry.name));
        if let Some(payload) = entry.data.as_deref() {
            let xml = String::from_utf8_lossy(payload);
            if let Ok(bundle) = synthesize_from_sdef_xml("preview", &entry.name, &xml, policy) {
                for ep in bundle.target.endpoints {
                    sdef_commands.insert(ep.command_path);
                }
            }
        }
    }

    let mut has_electron_asar = false;
    let mut ipc_channels = BTreeSet::new();
    if let Some(asar) = asar_entry
        && let Some(payload) = asar.data.as_deref()
    {
        has_electron_asar = true;
        if let Ok(report) = inspect_electron_asar_bytes(&asar.name, payload, policy) {
            for ch in report.ipc_channels {
                ipc_channels.insert(ch);
            }
            for route in report.api_routes {
                api_routes.insert(route);
            }
        }
    }

    // For native macOS apps without `.sdef` or `app.asar`, scan the top-level Mach-O executable
    // under `*.app/Contents/MacOS/*` for embedded REST/HTTP API routes and origins.
    if sdef_files.is_empty() && !has_electron_asar && !macho_entries.is_empty() {
        macho_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
        let selected = executable
            .as_deref()
            .and_then(|exe_name| {
                macho_entries.iter().find(|(_, e)| {
                    normalize_zip_entry_name(&e.name)
                        .rsplit('/')
                        .next()
                        .is_some_and(|base| base == exe_name)
                })
            })
            .or_else(|| macho_entries.first());

        if let Some((_, bin_entry)) = selected
            && let Some(payload) = bin_entry.data.as_deref()
            && detect_native_binary_format(payload) == Some("macho")
            && let Ok(native_report) = inspect_native_binary_bytes(&bin_entry.name, payload, policy)
        {
            for origin in native_report.origins {
                api_routes.insert(origin);
            }
            for ep in native_report.endpoints {
                api_routes.insert(ep);
            }
        }
    }

    Ok(MacosAppReport {
        app_name,
        bundle_id,
        version,
        executable,
        url_schemes: url_schemes.into_iter().collect(),
        sdef_files,
        sdef_commands: sdef_commands.into_iter().collect(),
        has_electron_asar,
        ipc_channels: ipc_channels.into_iter().collect(),
        api_routes: api_routes.into_iter().collect(),
        entries_count,
    })
}

/// Synthesizes a deterministic [`TargetSpec`] (`TargetKind::Desktop`) and [`EvidenceLedger`]
/// from a macOS `.app.zip` release archive under `AuthorizedDeep` policy.
///
/// Synthesizes commands from embedded `.sdef` AppleScript dictionaries, embedded Electron
/// `app.asar` IPC channels, registered `CFBundleURLSchemes`, and standard macOS bundle
/// lifecycle/preferences operations (`app launch`, `app status`, `app quit`, `defaults read`)
/// when neither `.sdef` nor `app.asar` commands are present.
pub fn synthesize_from_macos_app_zip_bytes(
    cli_name: &str,
    source_name: &str,
    bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    enforce_macos_app_zip_policy(policy)?;

    let report = inspect_macos_app_zip_bytes(source_name, bytes, policy)?;
    let entries = parse_macos_zip_entries(source_name, bytes)?;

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
        .map(normalize_semver_version)
        .unwrap_or_else(|| "0.1.0".to_string());

    // 1. Synthesize endpoints from any embedded `.sdef` AppleScript dictionaries.
    let mut sdef_entries: Vec<&MacosZipEntry<'_>> = entries
        .iter()
        .filter(|e| {
            let norm = normalize_zip_entry_name(&e.name);
            let lower = norm.to_ascii_lowercase();
            !is_ignored_macos_zip_path(&norm)
                && lower.ends_with(".sdef")
                && lower.contains(".app/contents/resources/")
        })
        .collect();
    sdef_entries.sort_by(|a, b| a.name.cmp(&b.name));

    for entry in sdef_entries {
        if let Some(payload) = entry.data.as_deref() {
            let xml = String::from_utf8_lossy(payload);
            let sdef_source = format!("{source_name}!{}", normalize_zip_entry_name(&entry.name));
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

    Ok(SynthesisBundle {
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
            auth: AuthFlow::None,
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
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

/// Inspects a native ELF, PE, or Mach-O binary under `AuthorizedDeep` policy.
///
/// Performs a bounded, zero-unsafe scan of printable ASCII string runs (handling both
/// NUL-terminated C/C++/Rust/Swift binaries and Go packed `.rodata` string tables) while
/// filtering compiler, runtime, stdlib, XML/W3C, license, and machine-code noise.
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

    let mut idx = 0usize;
    let len = scan_slice.len();
    while idx < len {
        // Advance to start of next printable ASCII run (0x20..=0x7e).
        while idx < len && !(0x20..=0x7e).contains(&scan_slice[idx]) {
            idx += 1;
        }
        let start = idx;
        while idx < len && (0x20..=0x7e).contains(&scan_slice[idx]) {
            idx += 1;
        }
        if idx - start >= 4
            && let Ok(run) = std::str::from_utf8(&scan_slice[start..idx])
        {
            scan_native_binary_ascii_run(run, &mut origins, &mut endpoints);
        }
    }

    Ok(NativeBinaryReport {
        format: format.to_string(),
        origins: origins.into_iter().take(32).collect(),
        endpoints: endpoints
            .into_iter()
            .take(MAX_NATIVE_BINARY_ENDPOINTS)
            .collect(),
    })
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

    if endpoints.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "no REST/HTTP API endpoints discovered in {} native binary '{source_name}'",
                report.format
            ),
        )
        .with_hint(
            "Verify the binary embeds HTTP/REST routes (/api/..., /rest/..., /v1/...) or supply a HAR/OpenAPI spec",
        ));
    }

    endpoints.sort_by(|a, b| a.command_path.cmp(&b.command_path));

    let base_url = select_native_base_url(cli_name, source_name, &report.origins);
    let extra_origins = report
        .origins
        .iter()
        .filter(|o| o.as_str() != base_url.as_str())
        .cloned()
        .collect();

    let unknowns = vec![ResidualUnknown {
        id: "unk_native_binary_runtime".to_string(),
        kind: "runtime_wire_capture".to_string(),
        question: format!(
            "Static {} binary inspection discovered candidate REST routes without recorded live wire schemas.",
            report.format.to_uppercase()
        ),
        suggested_action:
            "Record an authorized HAR 1.2 capture or probe a local instance to verify HTTP methods, auth headers, and response schemas."
                .to_string(),
        resolved: false,
    }];

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!(
                "Desktop CLI synthesized from {} native binary '{source_name}'",
                report.format.to_uppercase()
            ),
            kind: TargetKind::Desktop,
            policy,
            base_url,
            extra_origins,
            auth: AuthFlow::None,
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
}

fn select_native_base_url(cli_name: &str, source_name: &str, origins: &[String]) -> String {
    // 1. Prefer explicit loopback server origins with a port (e.g. `http://localhost:7700`,
    // `http://127.0.0.1:8384`), ordered by numeric port ascending so standard app ports like
    // 7700/8080/8090/8384 are preferred over auxiliary client ports like 11434.
    let mut loopback: Vec<(u16, &str)> = Vec::new();
    for origin in origins {
        if let Ok(u) = url::Url::parse(origin)
            && matches!(u.host_str(), Some("127.0.0.1" | "localhost"))
            && let Some(port) = u.port()
        {
            loopback.push((port, origin.as_str()));
        }
    }
    loopback.sort_by_key(|(port, origin)| (*port, *origin));
    if let Some((_, best)) = loopback.first() {
        return (*best).to_string();
    }

    // 2. Next, prefer an origin whose host mentions the CLI or binary stem (e.g. `caddyserver.com`).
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
    for stem in [cli_stem.as_str(), src_stem.as_str()] {
        if stem.len() >= 4
            && let Some(found) = origins.iter().find(|o| {
                url::Url::parse(o)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                    .is_some_and(|h| h.contains(stem))
            })
        {
            return found.clone();
        }
    }

    // 3. Fallback to first discovered origin or default local server origin.
    origins
        .first()
        .cloned()
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_string())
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

    let rec = EvidenceRecord::new(
        SourceKind::DesktopIpc,
        format!("{source_name}#{format}:{path_template}"),
        format!("Native {format} binary route '{path_template}' -> {command_path}"),
        Confidence::Medium,
        serde_json::json!({
            "transport": "http",
            "binary_format": format,
            "path_template": path_template,
            "command_path": command_path,
        }),
    );
    let ev_id = ledger.insert(rec);

    endpoints.push(EndpointSpec {
        command_path,
        description: format!("Call native {format} HTTP route '{path_template}'"),
        method: "GET".to_string(),
        path_template: path_template.to_string(),
        effects: Effects::ReadOnly,
        output_kind: OutputKind::Data,
        cardinality: Some(Cardinality::Single),
        pagination: None,
        destructive: false,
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
                || prev_slice.ends_with("vendor");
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

fn normalize_native_binary_route(raw: &str) -> Option<String> {
    if !raw.starts_with('/') {
        return None;
    }
    let path_only = raw.split(['?', '#']).next()?;
    let trimmed = path_only.trim_end_matches('/');
    if trimmed.len() < 5 || trimmed.len() > 80 {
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
/// `downloaddownload` -> `download`, `itemsprotobytes` -> `items`, `field_info.protoerror` -> `None`).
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

    // Reject or trim Go `.rodata` glued protobuf descriptor suffixes (`protobytes`, `protoerror`).
    let lower = seg.to_ascii_lowercase();
    if lower.ends_with(".protobytes") || lower.ends_with(".protoerror") {
        return None;
    }
    for glued in ["protobytes", "protoerror"] {
        if lower.ends_with(glued) {
            let prefix = seg[..seg.len() - glued.len()].trim_end_matches(['-', '_', '.']);
            return if prefix.len() >= 2 {
                Some(prefix)
            } else {
                None
            };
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
    // Look for a lowercase-to-uppercase boundary indicating a glued Go/Rust string literal,
    // HTTP header, or error message (e.g. `heapprofShutting`, `fileHost`, `embeddingsFound`).
    for i in 2..bytes.len() {
        if bytes[i - 1].is_ascii_lowercase() && bytes[i].is_ascii_uppercase() {
            let tail = &seg[i..];
            // Single trailing uppercase char (`feedH`, `liceH`) is x86-64 machine code noise:
            // reject the whole candidate rather than guessing a truncated word.
            if tail.len() == 1 {
                return None;
            }
            // If the tail starts with an HTTP header, multi-cap acronym, duplicate word
            // (e.g. `searchSearch`), or capitalized status/error word glued onto a lowercase
            // route segment, trim at the boundary.
            let is_glued_tail = tail.contains('-')
                || tail.bytes().take(2).all(|b| b.is_ascii_uppercase())
                || (i >= 4 && tail.eq_ignore_ascii_case(&seg[..i]))
                || matches!(
                    tail,
                    "Host"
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
// Pure-Rust bounded ZIP reader & macOS plist helpers for `.app.zip` archives
// ---------------------------------------------------------------------------

struct MacosZipEntry<'a> {
    name: String,
    data: Option<Cow<'a, [u8]>>,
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

fn should_extract_macos_zip_entry(name: &str) -> Option<usize> {
    let norm = normalize_zip_entry_name(name);
    if is_ignored_macos_zip_path(&norm) {
        return None;
    }
    let lower = norm.to_ascii_lowercase();
    if lower.ends_with(".app/contents/info.plist") && !is_nested_macos_subbundle(&lower) {
        return Some(MAX_MACOS_ZIP_TEXT_BYTES);
    }
    if lower.ends_with(".sdef") && lower.contains(".app/contents/resources/") {
        return Some(MAX_MACOS_ZIP_TEXT_BYTES);
    }
    if lower.ends_with(".app/contents/resources/app.asar") && !is_nested_macos_subbundle(&lower) {
        return Some(MAX_MACOS_ZIP_ASAR_BYTES);
    }
    if is_top_level_macos_executable_path(&norm, &lower) {
        return Some(MAX_MACOS_ZIP_BINARY_BYTES);
    }
    None
}

fn parse_macos_zip_entries<'a>(
    source_name: &str,
    bytes: &'a [u8],
) -> Result<Vec<MacosZipEntry<'a>>, ToolError> {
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
        let data = if let Some(max_bytes) = should_extract_macos_zip_entry(&name) {
            extract_zip_entry_payload(bytes, local_hdr_off, compression, comp_size, uncomp_size, max_bytes)
        } else {
            None
        };

        entries.push(MacosZipEntry { name, data });
        cursor = next_cursor;
    }

    Ok(entries)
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
}
