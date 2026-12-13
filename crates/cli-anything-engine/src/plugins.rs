//! R6 Plugin Registry (`list_workspace_plugins`) paired with `wit/cli-anything-plugin.wit`.
//!
//! Parses optional `[[plugins.mcp]]` and `[[plugins.wasm]]` declarations from
//! `<ws>/cli-anything.toml`, enforcing `consent = true` by default and verifying
//! SHA-256 checksums for local WASM/binary paths when provided.

use cli_anything_evidence::{ErrorKind, ToolError, sha256_hex};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

const PLUGIN_API_VERSION: &str = "cli-anything:plugin@0.1.0";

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
    let raw = fs::read_to_string(&config_path).map_err(|e| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("cannot read workspace config '{}': {e}", config_path.display()),
        )
        .with_hint("Run 'cli-anything synthesize' first to initialize cli-anything.toml")
    })?;

    let root: toml::Value = raw.parse().map_err(|e| {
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
    let candidate = Path::new(target);
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        ws_dir.join(candidate)
    };
    let Ok(bytes) = fs::read(&resolved) else {
        return false;
    };
    let actual = sha256_hex(&bytes);
    actual.eq_ignore_ascii_case(expected_hex.trim())
}
