//! R5 Cross-Agent Skill Installer (`setup_agent_skill`).
//!
//! Installs a generated Agent `SKILL.md` (and optional `references/` directory) into
//! standard agent client directories safely using TOCTOU-checked atomic writes.

use crate::safefile::atomic_write_checked;
use cli_anything_evidence::{ErrorKind, ToolError};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_CLIENTS: &[&str] = &[
    "claude-code",
    "codex",
    "gemini",
    "opencode",
    "cursor",
    "npx-skills",
];

/// Single planned or applied installation action for one agent client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupAction {
    pub client: String,
    pub target_path: String,
    pub applied: bool,
}

/// Aggregated report returned by [`setup_agent_skill`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupReport {
    pub skill_name: String,
    pub dry_run: bool,
    pub actions: Vec<SetupAction>,
}

/// Installs `skill_dir` (`SKILL.md` + optional `references/`) into `dest_root` for each
/// requested agent client (`claude-code`, `codex`, `gemini`, `opencode`, `cursor`,
/// `npx-skills`).
///
/// If `clients` is empty, targets all six supported clients. When `dry_run` is `true`,
/// computes and returns all target paths without writing to disk.
pub fn setup_agent_skill(
    skill_dir: &Path,
    dest_root: &Path,
    clients: &[String],
    dry_run: bool,
) -> Result<SetupReport, ToolError> {
    let skill_md_path = skill_dir.join("SKILL.md");
    let skill_bytes = fs::read(&skill_md_path).map_err(|e| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("cannot read skill file '{}': {e}", skill_md_path.display()),
        )
        .with_hint("Pass a skill directory containing SKILL.md")
    })?;

    let skill_name = skill_dir
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ToolError::new(
                ErrorKind::Usage,
                format!("cannot determine skill name from '{}'", skill_dir.display()),
            )
        })?
        .to_string();

    validate_skill_name(&skill_name)?;

    let selected_clients: Vec<String> = if clients.is_empty() {
        DEFAULT_CLIENTS.iter().map(|c| (*c).to_string()).collect()
    } else {
        clients
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect()
    };

    // Collect optional references/ files once.
    let refs_dir = skill_dir.join("references");
    let mut ref_files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    if refs_dir.is_dir() {
        collect_relative_files(&refs_dir, &refs_dir, &mut ref_files)?;
    }

    let mut actions = Vec::with_capacity(selected_clients.len());

    for client in selected_clients {
        let (target_display_path, is_cursor_mdc) = match client.as_str() {
            "claude-code" => (dest_root.join(".claude/skills").join(&skill_name), false),
            "codex" => (dest_root.join(".agents/skills").join(&skill_name), false),
            "gemini" => (dest_root.join(".gemini/skills").join(&skill_name), false),
            "opencode" => (dest_root.join(".opencode/skills").join(&skill_name), false),
            "cursor" => (
                dest_root
                    .join(".cursor/rules")
                    .join(format!("{skill_name}.mdc")),
                true,
            ),
            "npx-skills" => (dest_root.join("skills").join(&skill_name), false),
            other => {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!(
                        "unsupported agent client '{other}'; expected one of: {}",
                        DEFAULT_CLIENTS.join(", ")
                    ),
                ));
            }
        };

        if !dry_run {
            if is_cursor_mdc {
                atomic_write_checked(&target_display_path, &skill_bytes, false)?;
            } else {
                atomic_write_checked(&target_display_path.join("SKILL.md"), &skill_bytes, false)?;
                for (rel_path, bytes) in &ref_files {
                    let dst = target_display_path.join("references").join(rel_path);
                    atomic_write_checked(&dst, bytes, false)?;
                }
            }
        }

        actions.push(SetupAction {
            client,
            target_path: target_display_path.to_string_lossy().into_owned(),
            applied: !dry_run,
        });
    }

    Ok(SetupReport {
        skill_name,
        dry_run,
        actions,
    })
}

fn validate_skill_name(name: &str) -> Result<(), ToolError> {
    let safe = !name.is_empty()
        && name.len() <= 64
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains('\0');
    if !safe {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("invalid skill name '{name}'"),
        ));
    }
    Ok(())
}

fn collect_relative_files(
    root: &Path,
    current: &Path,
    out: &mut Vec<(PathBuf, Vec<u8>)>,
) -> Result<(), ToolError> {
    let rd = fs::read_dir(current).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to read directory '{}': {e}", current.display()),
        )
    })?;
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            ToolError::new(
                ErrorKind::Internal,
                format!("failed to inspect '{}': {e}", path.display()),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(ToolError::new(
                ErrorKind::PolicyDenied,
                format!("refused to copy symlink '{}' from skill references", path.display()),
            ));
        }
        if meta.is_dir() {
            collect_relative_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            let bytes = fs::read(&path).map_err(|e| {
                ToolError::new(
                    ErrorKind::Internal,
                    format!("failed to read reference file '{}': {e}", path.display()),
                )
            })?;
            out.push((rel, bytes));
        }
    }
    Ok(())
}
