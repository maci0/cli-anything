//! R6 Plugin Registry (`list_workspace_plugins`) paired with `wit/cli-anything-plugin.wit`.
//!
//! Parses optional `[[plugins.mcp]]` and `[[plugins.wasm]]` declarations from
//! `<ws>/cli-anything.toml`, enforcing `consent = true` by default and verifying
//! SHA-256 checksums for local WASM/binary paths when provided.

use crate::generate_workspace_dist;
use crate::safefile::atomic_write_checked;
use cli_anything_evidence::{ErrorKind, ToolError, sha256_hex};
use cli_anything_wire::scan_for_unredacted_secrets;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const PLUGIN_API_VERSION: &str = "cli-anything:plugin@0.1.0";
const WASM_MAGIC: &[u8; 4] = b"\0asm";

/// Single plugin declaration parsed from `cli-anything.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginEntry {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub consent: bool,
    pub sha256: Option<String>,
    pub verified: bool,
}

/// Plugin inventory and verification report returned by [`list_workspace_plugins`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginsReport {
    pub api_version: String,
    pub plugins: Vec<PluginEntry>,
}

/// Lists and verifies optional `[[plugins.mcp]]` and `[[plugins.wasm]]` entries in
/// `<ws>/cli-anything.toml`.
pub fn list_workspace_plugins(ws_dir: &Path) -> Result<PluginsReport, ToolError> {
    let config_path = ws_dir.join("cli-anything.toml");
    let raw_bytes = crate::safefile::read_regular_bounded(&config_path, 4 * 1024 * 1024).map_err(|e| {
        let kind = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::PolicyDenied
        };
        ToolError::new(
            kind,
            format!("cannot safely read workspace config '{}': {e}", config_path.display()),
        )
        .with_hint("Run 'cli-anything synthesize' first to initialize cli-anything.toml")
    })?;
    let raw = String::from_utf8(raw_bytes).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("workspace config '{}' is not valid UTF-8: {e}", config_path.display()),
        )
    })?;

    let root: toml::Value = toml::from_str(&raw).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid TOML in '{}': {e}", config_path.display()),
        )
    })?;

    let mut plugins = Vec::new();
    if let Some(plugins_tbl) = root.get("plugins").and_then(toml::Value::as_table) {
        if let Some(mcp_arr) = plugins_tbl.get("mcp").and_then(toml::Value::as_array) {
            for (idx, item) in mcp_arr.iter().enumerate() {
                if let Some(tbl) = item.as_table() {
                    plugins.push(parse_plugin_table(ws_dir, "mcp", idx, tbl));
                }
            }
        }
        if let Some(wasm_arr) = plugins_tbl.get("wasm").and_then(toml::Value::as_array) {
            for (idx, item) in wasm_arr.iter().enumerate() {
                if let Some(tbl) = item.as_table() {
                    plugins.push(parse_plugin_table(ws_dir, "wasm", idx, tbl));
                }
            }
        }
    }

    Ok(PluginsReport {
        api_version: PLUGIN_API_VERSION.to_string(),
        plugins,
    })
}

fn parse_plugin_table(
    ws_dir: &Path,
    kind: &str,
    idx: usize,
    tbl: &toml::map::Map<String, toml::Value>,
) -> PluginEntry {
    let id = tbl
        .get("id")
        .or_else(|| tbl.get("name"))
        .and_then(toml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("{kind}_{idx}"), ToString::to_string);

    let target = tbl
        .get("target")
        .or_else(|| tbl.get("path"))
        .or_else(|| tbl.get("command"))
        .or_else(|| tbl.get("url"))
        .and_then(toml::Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    // Enforce explicit user consent by default (`consent = true`).
    let consent = tbl
        .get("consent")
        .and_then(toml::Value::as_bool)
        .unwrap_or(true);

    let sha256 = tbl
        .get("sha256")
        .and_then(toml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let verified = match &sha256 {
        Some(expected_hex) if !target.is_empty() => verify_local_sha256(ws_dir, &target, expected_hex),
        _ => false,
    };

    PluginEntry {
        id,
        kind: kind.to_string(),
        target,
        consent,
        sha256,
        verified,
    }
}

fn verify_local_sha256(ws_dir: &Path, target: &str, expected_hex: &str) -> bool {
    let resolved = resolve_plugin_path(ws_dir, target);
    let Ok(bytes) = crate::safefile::read_regular_bounded(&resolved, 64 * 1024 * 1024) else {
        return false;
    };
    let actual = sha256_hex(&bytes);
    actual.eq_ignore_ascii_case(expected_hex.trim())
}

fn resolve_plugin_path(ws_dir: &Path, target: &str) -> PathBuf {
    let candidate = Path::new(target);
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        ws_dir.join(candidate)
    }
}

fn detect_wasmtime_available() -> bool {
    Command::new("wasmtime")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
}

/// Verification report returned by [`verify_workspace_plugins`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginVerifyReport {
    pub passed: bool,
    pub api_version: String,
    pub wasmtime_available: bool,
    pub verified_count: usize,
    pub failed_count: usize,
    pub findings: Vec<String>,
}

/// Verifies all configured plugins in `<ws_dir>/cli-anything.toml`:
/// - checks explicit user `consent` policy (`consent == true`),
/// - verifies SHA-256 digests,
/// - validates the 4-byte `\0asm` WebAssembly magic header on any local `.wasm` plugin file,
/// - and detects whether the `wasmtime` CLI runtime is available on `PATH`.
pub fn verify_workspace_plugins(ws_dir: &Path) -> Result<PluginVerifyReport, ToolError> {
    let inv = list_workspace_plugins(ws_dir)?;
    let wasmtime_available = detect_wasmtime_available();
    let mut verified_count = 0usize;
    let mut failed_count = 0usize;
    let mut findings = Vec::new();

    for plugin in &inv.plugins {
        let mut plugin_ok = true;

        if !plugin.consent {
            plugin_ok = false;
            findings.push(format!(
                "plugin '{}' ({}) has consent=false; explicit user consent is required",
                plugin.id, plugin.kind
            ));
        }

        if plugin.target.is_empty() {
            plugin_ok = false;
            findings.push(format!(
                "plugin '{}' ({}) is missing target/path/command",
                plugin.id, plugin.kind
            ));
        }

        let is_wasm = plugin.kind.eq_ignore_ascii_case("wasm")
            || plugin.target.to_ascii_lowercase().ends_with(".wasm");

        if is_wasm && !plugin.target.is_empty() {
            let resolved = resolve_plugin_path(ws_dir, &plugin.target);
            match crate::safefile::read_regular_bounded(&resolved, 64 * 1024 * 1024) {
                Ok(bytes) => {
                    if !bytes.starts_with(WASM_MAGIC) {
                        plugin_ok = false;
                        findings.push(format!(
                            "wasm plugin '{}' file '{}' is missing \\0asm magic header",
                            plugin.id, plugin.target
                        ));
                    }
                }
                Err(e) => {
                    plugin_ok = false;
                    findings.push(format!(
                        "wasm plugin '{}' file '{}' cannot be read: {e}",
                        plugin.id, plugin.target
                    ));
                }
            }

            match &plugin.sha256 {
                None => {
                    plugin_ok = false;
                    findings.push(format!(
                        "wasm plugin '{}' is missing required sha256 digest",
                        plugin.id
                    ));
                }
                Some(_) if !plugin.verified => {
                    plugin_ok = false;
                    findings.push(format!(
                        "wasm plugin '{}' failed SHA-256 digest verification",
                        plugin.id
                    ));
                }
                Some(_) => {}
            }
        } else if plugin.sha256.is_some() && !plugin.verified {
            plugin_ok = false;
            findings.push(format!(
                "plugin '{}' ({}) failed SHA-256 digest verification",
                plugin.id, plugin.kind
            ));
        }

        if plugin_ok {
            verified_count += 1;
        } else {
            failed_count += 1;
        }
    }

    Ok(PluginVerifyReport {
        passed: failed_count == 0,
        api_version: inv.api_version,
        wasmtime_available,
        verified_count,
        failed_count,
        findings,
    })
}

/// Summary returned by [`build_registry_index`] after aggregating workspace registry entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryBuildReport {
    pub output_path: PathBuf,
    pub entries_count: usize,
    pub cli_names: Vec<String>,
}

/// Aggregates `dist/registry-entry.json` from each workspace in `ws_dirs` (generating `dist`
/// on the fly if missing), sorts entries deterministically by `name`, and atomically writes
/// the combined `registry.json` index to `out_path`.
pub fn build_registry_index(
    ws_dirs: &[PathBuf],
    out_path: &Path,
) -> Result<RegistryBuildReport, ToolError> {
    let mut keyed_entries: Vec<(String, serde_json::Value)> = Vec::with_capacity(ws_dirs.len());

    for ws_dir in ws_dirs {
        let entry_path = ws_dir.join("dist/registry-entry.json");
        if !entry_path.is_file() {
            generate_workspace_dist(ws_dir)?;
        }
        let raw = fs::read_to_string(&entry_path).map_err(|e| {
            ToolError::new(
                ErrorKind::NotFound,
                format!(
                    "cannot read registry entry '{}': {e}",
                    entry_path.display()
                ),
            )
        })?;
        let val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!(
                    "invalid JSON in registry entry '{}': {e}",
                    entry_path.display()
                ),
            )
        })?;
        let name = val
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!(
                        "registry entry '{}' is missing non-empty string 'name'",
                        entry_path.display()
                    ),
                )
            })?
            .to_string();
        keyed_entries.push((name, val));
    }

    keyed_entries.sort_by(|(a_name, a_val), (b_name, b_val)| {
        a_name.cmp(b_name).then_with(|| {
            let a_ver = a_val
                .get("version")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let b_ver = b_val
                .get("version")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            a_ver.cmp(b_ver)
        })
    });

    let cli_names: Vec<String> = keyed_entries.iter().map(|(n, _)| n.clone()).collect();
    let entries: Vec<serde_json::Value> = keyed_entries.into_iter().map(|(_, v)| v).collect();
    let entries_count = entries.len();

    let index_doc = serde_json::json!({
        "schema_version": 1,
        "entries_count": entries_count,
        "entries": entries,
    });

    let rendered = format!(
        "{}\n",
        serde_json::to_string_pretty(&index_doc).map_err(|e| {
            ToolError::new(
                ErrorKind::Internal,
                format!("failed to serialize registry index JSON: {e}"),
            )
        })?
    );

    let secret_hits = scan_for_unredacted_secrets(&rendered);
    if !secret_hits.is_empty() {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            format!(
                "refused to write registry index containing unredacted secret: {}",
                secret_hits.join("; ")
            ),
        ));
    }

    atomic_write_checked(out_path, rendered.as_bytes(), false)?;

    Ok(RegistryBuildReport {
        output_path: out_path.to_path_buf(),
        entries_count,
        cli_names,
    })
}

