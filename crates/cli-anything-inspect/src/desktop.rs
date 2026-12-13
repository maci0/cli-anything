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

/// Maximum size of a single ASAR file entry scanned for IPC/API strings (8 MiB).
const MAX_ASAR_SCANNED_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum decompressed size for regular plist/sdef/text entries inside a macOS `.app.zip` (16 MiB).
const MAX_MACOS_ZIP_TEXT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum decompressed size for an embedded `app.asar` inside a macOS `.app.zip` (256 MiB).
const MAX_MACOS_ZIP_ASAR_BYTES: usize = 256 * 1024 * 1024;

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
    host.contains('.')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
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
            {
                api_routes.insert(candidate.to_string());
            }
        }
    }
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

    let mut group = sanitize_desktop_token(raw_group);
    if is_reserved_top_level(&group) {
        group = format!("ipc-{group}");
    }
    let action = sanitize_desktop_token(raw_action);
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
/// optional `*.app/Contents/Resources/*.sdef` AppleScript scripting dictionaries, and
/// optional `*.app/Contents/Resources/app.asar` Electron archives.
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
                if let Ok(strings) = crate::mobile::parse_bplist00_strings(payload) {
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
                        api_routes.insert(m.as_str().to_string());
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

    // 4. For native macOS apps without `.sdef` or `app.asar` (e.g. AppKit/SwiftUI apps),
    // synthesize standard bundle lifecycle & `defaults` commands backed by Info.plist evidence.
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
                "macOS bundle '{display_name}' does not expose an .sdef dictionary or app.asar; only bundle lifecycle and defaults commands were synthesized."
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

fn is_ignored_desktop_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "localhost"
        || h == "127.0.0.1"
        || h == "0.0.0.0"
        || h == "example.com"
        || h.ends_with(".example.com")
        || h == "example.org"
        || h.ends_with(".example.org")
        || h.ends_with(".example")
        || h.ends_with(".test")
        || h.ends_with(".invalid")
        || h.ends_with(".local")
        || h == "w3.org"
        || h.ends_with(".w3.org")
        || h == "xmlsoap.org"
        || h.ends_with(".xmlsoap.org")
        || h == "apple.com"
        || h.ends_with(".apple.com")
        || h == "mozilla.org"
        || h.ends_with(".mozilla.org")
        || h == "npmjs.org"
        || h.ends_with(".npmjs.org")
        || h == "json-schema.org"
        || h.ends_with(".json-schema.org")
        || h == "schema.org"
        || h.ends_with(".schema.org")
}

fn extract_clean_desktop_origins(routes: &[String]) -> Vec<String> {
    let mut origins = BTreeSet::new();
    for raw in routes {
        if let Ok(u) = url::Url::parse(raw)
            && matches!(u.scheme(), "http" | "https")
            && let Some(host) = u.host_str()
            && host.contains('.')
            && !is_ignored_desktop_host(host)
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
        if !host.contains('.') || is_ignored_desktop_host(host) {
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
}
