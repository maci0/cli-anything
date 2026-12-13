//! R4 Gauntlet Resilience: TOCTOU-checked atomic file writes, RAII advisory workspace
//! lockfiles, and size-bounded JSONL execution checkpoints.

use cli_anything_evidence::{ErrorKind, ToolError};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_CHECKPOINTS_BYTES: usize = 1024 * 1024; // 1 MiB hard bound
static SAFE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Checks `path` using `symlink_metadata` and refuses symlinks, FIFOs, sockets,
/// directories, or other non-regular file types before any write or rename.
fn ensure_not_symlink_or_special(path: &Path) -> Result<(), ToolError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(ToolError::new(
                    ErrorKind::PolicyDenied,
                    format!("refused to write through symlink '{}'", path.display()),
                )
                .with_hint("Target path must be a regular file, not a symbolic link"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
                    return Err(ToolError::new(
                        ErrorKind::PolicyDenied,
                        format!(
                            "refused to write to special file (FIFO/socket/device) '{}'",
                            path.display()
                        ),
                    ));
                }
            }
            if !ft.is_file() {
                return Err(ToolError::new(
                    ErrorKind::PolicyDenied,
                    format!(
                        "refused to overwrite non-regular file '{}'",
                        path.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ToolError::new(
            ErrorKind::Internal,
            format!("failed to inspect metadata for '{}': {e}", path.display()),
        )),
    }
}

/// Atomically writes `bytes` to `path` after refusing symlinks, FIFOs, and other
/// special file types via `symlink_metadata`.
///
/// Writes to a unique sibling temporary file created with `create_new(true)`, applies
/// `0o600` permissions on Unix when `mode_600` is `true`, re-verifies `path` metadata,
/// and atomically renames the temporary file into place.
pub fn atomic_write_checked(path: &Path, bytes: &[u8], mode_600: bool) -> Result<(), ToolError> {
    ensure_not_symlink_or_special(path)?;

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to create directory '{}': {e}", parent.display()),
        )
    })?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let seq = SAFE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    if mode_600 {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let mut file = open_opts.open(&tmp_path).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to create temporary file '{}': {e}", tmp_path.display()),
        )
    })?;

    #[cfg(unix)]
    if mode_600 {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(ToolError::new(
                ErrorKind::Internal,
                format!("failed to set 0600 permissions on '{}': {e}", tmp_path.display()),
            ));
        }
    }

    if let Err(e) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(ToolError::new(
            ErrorKind::Internal,
            format!("failed to write temporary file '{}': {e}", tmp_path.display()),
        ));
    }
    drop(file);

    // Re-check destination immediately before rename to narrow TOCTOU window.
    if let Err(err) = ensure_not_symlink_or_special(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ToolError::new(
            ErrorKind::Internal,
            format!("failed to atomically replace '{}': {e}", path.display()),
        ));
    }

    Ok(())
}

/// RAII advisory lockfile guard for `.cli-anything.lock`.
///
/// Removes the lockfile automatically when dropped.
#[derive(Debug)]
pub struct WorkspaceLock {
    lock_path: PathBuf,
}

impl WorkspaceLock {
    /// Returns the filesystem path of the held lockfile.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for WorkspaceLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

/// Acquires an exclusive advisory lockfile `<ws_dir>/.cli-anything.lock` via
/// `OpenOptions::create_new(true)` containing the current PID.
///
/// Returns [`ErrorKind::Conflict`] if the workspace is already locked.
pub fn acquire_workspace_lock(ws_dir: &Path) -> Result<WorkspaceLock, ToolError> {
    fs::create_dir_all(ws_dir).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to create workspace directory '{}': {e}", ws_dir.display()),
        )
    })?;

    let lock_path = ws_dir.join(".cli-anything.lock");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                ToolError::new(
                    ErrorKind::Conflict,
                    format!(
                        "workspace '{}' is already locked by '{}'",
                        ws_dir.display(),
                        lock_path.display()
                    ),
                )
                .with_hint("Wait for the active operation to complete or remove a stale .cli-anything.lock")
            } else {
                ToolError::new(
                    ErrorKind::Internal,
                    format!("failed to create workspace lock '{}': {e}", lock_path.display()),
                )
            }
        })?;

    let pid_line = format!("{}\n", std::process::id());
    if let Err(e) = file.write_all(pid_line.as_bytes()).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&lock_path);
        return Err(ToolError::new(
            ErrorKind::Internal,
            format!("failed to write PID to workspace lock '{}': {e}", lock_path.display()),
        ));
    }

    Ok(WorkspaceLock { lock_path })
}

/// Single persisted checkpoint entry stored in `<ws_dir>/state/checkpoints.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointEntry {
    pub step: String,
    pub status: String,
    pub detail: String,
    pub timestamp_unix: u64,
}

/// Appends a JSONL checkpoint entry to `<ws_dir>/state/checkpoints.jsonl`, keeping the
/// file bounded to at most 1 MiB (dropping oldest lines if needed) and writing atomically.
pub fn append_checkpoint(ws_dir: &Path, entry: &CheckpointEntry) -> Result<(), ToolError> {
    let mut line = serde_json::to_string(entry).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to serialize checkpoint entry: {e}"),
        )
    })?;
    line.push('\n');

    if line.len() > MAX_CHECKPOINTS_BYTES {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "single checkpoint entry ({} bytes) exceeds 1 MiB bound",
                line.len()
            ),
        ));
    }

    let path = ws_dir.join("state/checkpoints.jsonl");
    ensure_not_symlink_or_special(&path)?;

    let existing = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(ToolError::new(
                ErrorKind::Internal,
                format!("failed to read checkpoints file '{}': {e}", path.display()),
            ));
        }
    };

    let mut lines: Vec<&str> = existing.lines().filter(|l| !l.trim().is_empty()).collect();
    let new_line_trimmed = line.trim_end_matches('\n');
    lines.push(new_line_trimmed);

    // Keep the most recent lines whose serialized JSONL representation fits within 1 MiB.
    let mut total_bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
    let mut start_idx = 0usize;
    while total_bytes > MAX_CHECKPOINTS_BYTES && start_idx + 1 < lines.len() {
        total_bytes = total_bytes.saturating_sub(lines[start_idx].len() + 1);
        start_idx += 1;
    }

    let mut buf = String::with_capacity(total_bytes);
    for l in &lines[start_idx..] {
        buf.push_str(l);
        buf.push('\n');
    }

    atomic_write_checked(&path, buf.as_bytes(), false)
}

/// Loads all recorded checkpoints from `<ws_dir>/state/checkpoints.jsonl`.
/// Returns an empty vector if the checkpoint file does not exist yet.
pub fn load_checkpoints(ws_dir: &Path) -> Result<Vec<CheckpointEntry>, ToolError> {
    let path = ws_dir.join("state/checkpoints.jsonl");
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(ToolError::new(
                ErrorKind::Internal,
                format!("failed to read checkpoints file '{}': {e}", path.display()),
            ));
        }
    };

    let mut entries = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: CheckpointEntry = serde_json::from_str(trimmed).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!(
                    "invalid JSONL checkpoint at line {} of '{}': {e}",
                    idx + 1,
                    path.display()
                ),
            )
        })?;
        entries.push(entry);
    }
    Ok(entries)
}
