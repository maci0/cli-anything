//! Desktop app lift providers: Electron ASAR (`AuthorizedDeep`), Linux D-Bus Introspection XML
//! (`CleanRoom`), and macOS `.sdef` AppleScript scripting dictionaries (`CleanRoom`).

use crate::graphql::to_kebab_case;
use crate::{SynthesisBundle, enforce_policy, extract_js_routes};
use cli_anything_evidence::{
    Confidence, ErrorKind, EvidenceLedger, EvidenceRecord, SourceKind, ToolError,
};
use cli_anything_ir::clispec::{Cardinality, Effects, FieldItems, FieldType, OutputField, OutputKind};
use cli_anything_ir::{
    AuthFlow, EndpointSpec, ParamLocation, ParamSpec, PolicyMode, TargetKind, TargetSpec,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Report from static inspection of an Electron `.asar` archive (`AuthorizedDeep`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsarReport {
    pub files: Vec<String>,
    pub ipc_channels: Vec<String>,
    pub api_routes: Vec<String>,
}

/// Report from inspecting a persisted desktop project/data file (SQLite 3, JSON, TOML, XML/Plist).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedFormatReport {
    pub format: String,
    pub root_keys: Vec<String>,
    pub suggested_commands: Vec<String>,
}

/// Inspects an Electron `.asar` binary archive under `AuthorizedDeep` policy.
///
/// Parses the real Chromium 16-byte Pickle header + JSON file tree and scans embedded JS/TS/JSON
/// files for `ipcMain.handle` / `ipcRenderer.invoke` channels and API routes.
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

fn scan_electron_js(
    source: &str,
    ipc_channels: &mut BTreeSet<String>,
    api_routes: &mut BTreeSet<String>,
) {
    if let Ok(re) = Regex::new(
        r#"(?:ipcMain\.(?:handle|handleOnce|on|once)|ipcRenderer\.(?:invoke|send|sendSync))\s*\(\s*["'`]([^"'`]+)["'`]"#,
    ) {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let ch = m.as_str().trim();
                if !ch.is_empty() {
                    ipc_channels.insert(ch.to_string());
                }
            }
        }
    }
    for route in extract_js_routes(source) {
        api_routes.insert(route);
    }
    if let Ok(re) = Regex::new(r#"https?://[A-Za-z0-9._-]+(?::[0-9]+)?(?:/[A-Za-z0-9_./{}$:-]*)?"#) {
        for m in re.find_iter(source) {
            api_routes.insert(m.as_str().to_string());
        }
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
        let iface_kebab = to_kebab_case(short_iface);

        // Paired <method ...>...</method>
        for mcap in method_re.captures_iter(iface_body) {
            let m_attrs = mcap.get(1).map_or("", |m| m.as_str());
            let m_body = mcap.get(2).map_or("", |m| m.as_str());
            let Some(method_name) = attr_value(m_attrs, "name") else {
                continue;
            };

            let mut params = Vec::new();
            let mut output_fields = Vec::new();

            for (arg_idx, acap) in arg_re.captures_iter(m_body).enumerate() {
                let a_attrs = acap.get(1).map_or("", |m| m.as_str());
                let arg_name = attr_value(a_attrs, "name")
                    .unwrap_or_else(|| format!("arg{arg_idx}"));
                let sig = attr_value(a_attrs, "type").unwrap_or_else(|| "s".to_string());
                let direction = attr_value(a_attrs, "direction").unwrap_or_else(|| "in".to_string());

                if direction == "out" {
                    output_fields.push(dbus_sig_to_output_field(&arg_name, &sig));
                } else {
                    params.push(ParamSpec {
                        cli_flag: format!("--{}", to_kebab_case(&arg_name)),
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
    source_name: &str,
    iface_name: &str,
    iface_kebab: &str,
    method_name: &str,
    params: Vec<ParamSpec>,
    output_fields: Vec<OutputField>,
) {
    let method_kebab = to_kebab_case(method_name);
    let command_path = format!("{iface_kebab} {method_kebab}");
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

    for ccap in cmd_re.captures_iter(xml) {
        let c_attrs = ccap.get(1).map_or("", |m| m.as_str());
        let c_body = ccap.get(2).map_or("", |m| m.as_str());
        let Some(cmd_name) = attr_value(c_attrs, "name") else {
            continue;
        };
        let cmd_desc = attr_value(c_attrs, "description")
            .unwrap_or_else(|| format!("Invoke AppleScript command '{cmd_name}'"));

        let mut params = Vec::new();
        if let Some(dcap) = direct_re.captures(c_body) {
            let d_attrs = dcap.get(1).map_or("", |m| m.as_str());
            let ptype = map_sdef_type(attr_value(d_attrs, "type").as_deref().unwrap_or("text"));
            let optional = attr_value(d_attrs, "optional").is_some_and(|v| v == "yes");
            params.push(ParamSpec {
                name: "target".to_string(),
                cli_flag: "--target".to_string(),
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
            params.push(ParamSpec {
                cli_flag: format!("--{}", to_kebab_case(&pname)),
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

fn push_sdef_endpoint(
    ledger: &mut EvidenceLedger,
    endpoints: &mut Vec<EndpointSpec>,
    source_name: &str,
    cmd_name: &str,
    description: String,
    params: Vec<ParamSpec>,
    output_fields: Vec<OutputField>,
) {
    let command_path = to_kebab_case(cmd_name);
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
        path_template: format!("/sdef/{command_path}"),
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
