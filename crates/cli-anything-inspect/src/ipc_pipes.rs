//! Live device discovery (`adb`, `xcrun simctl`) and cross-platform local IPC / Named Pipe normalization.

use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::PolicyMode;
use serde::{Deserialize, Serialize};
use std::process::Command;

/// A live physical device, emulator, or simulator discovered on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredDevice {
    pub id: String,
    pub state: String,
    pub platform: String,
}

/// Normalized local IPC endpoint specification (Windows Named Pipe or Unix domain socket).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedPipeSpec {
    pub path: String,
    pub platform: String,
    pub framing: String,
}

fn enforce_device_policy(action: &str, policy: PolicyMode) -> Result<(), ToolError> {
    if policy == PolicyMode::CleanRoom {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            format!("{action} is refused in clean-room mode"),
        )
        .with_hint(
            "Only inspect devices or simulators you own or are authorized to examine; pass --policy authorized-deep",
        ));
    }
    Ok(())
}

/// Parses the stdout of `adb devices` into structured [`DiscoveredDevice`] entries.
pub fn parse_adb_devices_output(stdout: &str) -> Vec<DiscoveredDevice> {
    let mut devices = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("List of devices")
            || trimmed.starts_with("* daemon")
        {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let (Some(id), Some(state)) = (parts.next(), parts.next()) {
            devices.push(DiscoveredDevice {
                id: id.to_string(),
                state: state.to_string(),
                platform: "android".to_string(),
            });
        }
    }
    devices
}

/// Lists attached Android devices/emulators via `adb devices`.
///
/// Enforces [`PolicyMode::AuthorizedDeep`] and returns [`ErrorKind::NotFound`] if `adb` is not on `PATH`.
pub fn list_adb_devices(policy: PolicyMode) -> Result<Vec<DiscoveredDevice>, ToolError> {
    enforce_device_policy("live Android ADB device discovery", policy)?;

    let output = Command::new("adb").arg("devices").output().map_err(|e| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("adb is not installed or not available on PATH: {e}"),
        )
        .with_hint("Install Android Platform-Tools and ensure 'adb' is on PATH")
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ToolError::new(
            ErrorKind::Internal,
            format!("adb devices exited with status {}: {stderr}", output.status),
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_adb_devices_output(&stdout))
}

/// Parses the JSON stdout of `xcrun simctl list devices -j` into structured [`DiscoveredDevice`] entries.
pub fn parse_ios_simulators_json(stdout: &str) -> Result<Vec<DiscoveredDevice>, ToolError> {
    let parsed: serde_json::Value = serde_json::from_str(stdout).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid xcrun simctl JSON output: {e}"),
        )
    })?;

    let devices_map = parsed
        .get("devices")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            ToolError::new(
                ErrorKind::Usage,
                "xcrun simctl JSON missing top-level 'devices' object",
            )
        })?;

    let mut devices = Vec::new();
    for runtime_list in devices_map.values() {
        let Some(arr) = runtime_list.as_array() else {
            continue;
        };
        for entry in arr {
            let Some(udid) = entry.get("udid").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if udid.trim().is_empty() {
                continue;
            }
            let state = entry
                .get("state")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Unknown");
            devices.push(DiscoveredDevice {
                id: udid.to_string(),
                state: state.to_string(),
                platform: "ios".to_string(),
            });
        }
    }
    Ok(devices)
}

/// Lists iOS simulators via `xcrun simctl list devices -j`.
///
/// Enforces [`PolicyMode::AuthorizedDeep`] and returns [`ErrorKind::NotFound`] if `xcrun` is not on `PATH`.
pub fn list_ios_simulators(policy: PolicyMode) -> Result<Vec<DiscoveredDevice>, ToolError> {
    enforce_device_policy("live iOS simulator discovery", policy)?;

    let output = Command::new("xcrun")
        .args(["simctl", "list", "devices", "-j"])
        .output()
        .map_err(|e| {
            ToolError::new(
                ErrorKind::NotFound,
                format!("xcrun is not installed or not available on PATH: {e}"),
            )
            .with_hint("iOS simulator discovery requires macOS with Xcode Command Line Tools ('xcrun')")
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ToolError::new(
            ErrorKind::Internal,
            format!("xcrun simctl exited with status {}: {stderr}", output.status),
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_ios_simulators_json(&stdout)
}

/// Normalizes a logical IPC endpoint name into a platform-specific Windows Named Pipe
/// (`\\.\pipe\<name>`) or Unix domain socket (`/tmp/<name>.sock` or `$XDG_RUNTIME_DIR/<name>.sock`).
///
/// Rejects empty names, path traversal (`..`), and path separators with [`ErrorKind::Usage`].
pub fn normalize_ipc_endpoint(name: &str, windows: bool) -> Result<NamedPipeSpec, ToolError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "IPC endpoint name must not be empty",
        ));
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("IPC endpoint name '{name}' contains forbidden path traversal or separator characters"),
        )
        .with_hint("Use a simple alphanumeric endpoint identifier without '/', '\\', or '..'"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("IPC endpoint name '{name}' contains unsupported characters"),
        )
        .with_hint("Allowed characters for IPC endpoint names are ASCII letters, digits, '-', '_', and '.'"));
    }

    if windows {
        Ok(NamedPipeSpec {
            path: format!(r"\\.\pipe\{trimmed}"),
            platform: "windows".to_string(),
            framing: "named-pipe-ndjson".to_string(),
        })
    } else {
        let base_dir = std::env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|dir| {
                let d = dir.trim();
                !d.is_empty() && d.starts_with('/') && !d.contains("..")
            })
            .unwrap_or_else(|| "/tmp".to_string());
        let sock_name = if trimmed.ends_with(".sock") {
            trimmed.to_string()
        } else {
            format!("{trimmed}.sock")
        };
        Ok(NamedPipeSpec {
            path: format!("{}/{sock_name}", base_dir.trim_end_matches('/')),
            platform: "unix".to_string(),
            framing: "unix-domain-ndjson".to_string(),
        })
    }
}
