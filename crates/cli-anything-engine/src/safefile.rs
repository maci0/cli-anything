//! R4 Gauntlet Resilience & Policy #2: Symlink/FIFO-safe regular file opens,
//! TOCTOU-checked atomic private file writes, cross-platform RAII workspace lockfiles
//! with in-process realpath contention registry, and size-bounded JSONL execution checkpoints.

use cli_anything_evidence::{ErrorKind, ToolError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

const MAX_CHECKPOINTS_BYTES: usize = 1024 * 1024; // 1 MiB hard bound
static SAFE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Sysexits `EX_TEMPFAIL` exit code (75) returned on workspace lock contention.
pub const EX_TEMPFAIL: i32 = 75;

static HELD_LOCKS: LazyLock<Mutex<BTreeSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(BTreeSet::new()));

/// Typed error returned by [`WorkspaceLock::acquire`].
#[derive(Debug)]
pub enum LockError {
    /// Another holder (in-process or another live process) currently owns the lock.
    Busy { path: PathBuf },
    /// Underlying filesystem I/O failure while creating or writing the lockfile.
    Io { path: PathBuf, source: io::Error },
}

impl LockError {
    /// Returns the conventional CLI exit code (`75` / `EX_TEMPFAIL` for [`Self::Busy`]).
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Busy { .. } => EX_TEMPFAIL,
            Self::Io { .. } => 1,
        }
    }
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy { path } => write!(f, "workspace lock '{}' is busy", path.display()),
            Self::Io { path, source } => {
                write!(f, "failed to manage workspace lock '{}': {source}", path.display())
            }
        }
    }
}

impl std::error::Error for LockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Busy { .. } => None,
            Self::Io { source, .. } => Some(source),
        }
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_OPEN_REGULAR_FLAGS: i32 = 0o0100000 | 0o0004000 | 0o2000000; // O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x"
    )
))]
const UNIX_OPEN_REGULAR_FLAGS: i32 = 0o0400000 | 0o0004000 | 0o2000000; // O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC

#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x"
    ))
))]
const UNIX_OPEN_REGULAR_FLAGS: i32 = 0;

#[cfg(target_os = "macos")]
const UNIX_OPEN_REGULAR_FLAGS: i32 = 0x0100 | 0x0004 | 0x1000000; // O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const UNIX_OPEN_REGULAR_FLAGS: i32 = 0;

#[cfg(target_os = "linux")]
const UNIX_OPEN_INPUT_FLAGS: i32 = 0o0004000 | 0o2000000; // O_NONBLOCK | O_CLOEXEC

#[cfg(target_os = "macos")]
const UNIX_OPEN_INPUT_FLAGS: i32 = 0x0004 | 0x1000000; // O_NONBLOCK | O_CLOEXEC

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const UNIX_OPEN_INPUT_FLAGS: i32 = 0;

fn open_read_regular_with_meta(path: &Path) -> io::Result<(File, fs::Metadata)> {
    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if UNIX_OPEN_REGULAR_FLAGS != 0 {
            opts.custom_flags(UNIX_OPEN_REGULAR_FLAGS);
        } else {
            let meta = fs::symlink_metadata(path)?;
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refused to open non-regular file '{}'", path.display()),
                ));
            }
        }
    }

    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refused to open non-regular file '{}'", path.display()),
            ));
        }
    }

    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refused to read non-regular file (FIFO/directory/device/socket) '{}'",
                path.display()
            ),
        ));
    }
    Ok((file, meta))
}

/// Opens `path` for reading only if it is a regular file, rejecting symlinks, FIFOs,
/// sockets, devices, and directories atomically without TOCTOU races.
///
/// On Linux and macOS, opens with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and verifies
/// `file.metadata()?.file_type().is_file()` on the opened descriptor (`fstat`).
pub fn open_read_regular(path: &Path) -> io::Result<File> {
    open_read_regular_with_meta(path).map(|(file, _)| file)
}

/// Safely opens `path` via [`open_read_regular`] and reads at most `max_bytes` bytes.
///
/// Returns `ErrorKind::InvalidData` if the file exceeds `max_bytes`.
pub fn read_regular_bounded(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let (file, meta) = open_read_regular_with_meta(path)?;
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' ({} bytes) exceeds maximum allowed size of {max_bytes} bytes",
                path.display(),
                meta.len()
            ),
        ));
    }

    let cap = usize::try_from(meta.len()).unwrap_or(max_bytes).min(max_bytes);
    let mut buf = Vec::with_capacity(cap);
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' grew beyond maximum allowed size of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

/// Safely reads a regular UTF-8 text file via [`read_regular_bounded`].
pub fn read_regular_string_bounded(path: &Path, max_bytes: usize) -> io::Result<String> {
    let bytes = read_regular_bounded(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file '{}' is not valid UTF-8: {e}", path.display()),
        )
    })
}

fn open_read_input_regular_with_meta(path: &Path) -> io::Result<(File, fs::Metadata)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if UNIX_OPEN_INPUT_FLAGS != 0 {
            opts.custom_flags(UNIX_OPEN_INPUT_FLAGS);
        }
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refused to read non-regular input (FIFO/directory/device/socket) '{}'",
                path.display()
            ),
        ));
    }
    Ok((file, meta))
}

/// Opens a user-supplied input file safely without hanging on FIFOs or reading directories/devices.
///
/// Unlike [`open_read_regular`] (which also sets `O_NOFOLLOW` for workspace-internal files), this
/// allows legitimate user symlinks to regular files while still opening with `O_NONBLOCK | O_CLOEXEC`
/// and verifying `file.metadata()?.file_type().is_file()` on the open descriptor.
pub fn open_read_input_regular(path: &Path) -> io::Result<File> {
    open_read_input_regular_with_meta(path).map(|(file, _)| file)
}

/// Safely reads a user-supplied regular input file up to `max_bytes` bytes (rejecting FIFOs,
/// devices, directories, and oversized files).
pub fn read_input_bounded(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let (file, meta) = open_read_input_regular_with_meta(path)?;
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "input '{}' ({} bytes) exceeds maximum allowed size of {max_bytes} bytes",
                path.display(),
                meta.len()
            ),
        ));
    }
    let cap = usize::try_from(meta.len()).unwrap_or(max_bytes).min(max_bytes);
    let mut buf = Vec::with_capacity(cap);
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "input '{}' grew beyond maximum allowed size of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

fn ensure_not_symlink_or_special_io(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refused to write through symlink '{}'", path.display()),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "refused to write to special file (FIFO/socket/device) '{}'",
                            path.display()
                        ),
                    ));
                }
            }
            if !ft.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refused to overwrite non-regular file '{}'", path.display()),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Atomically writes `bytes` to `path` with strict private permissions:
/// - Refuses symlinks, FIFOs, sockets, devices, and directories.
/// - Creates missing parent directories with mode `0o700` on Unix.
/// - Writes a unique sibling temporary file with mode `0o600` on Unix, calls `sync_all()`,
///   re-verifies destination metadata, and atomically renames into place.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    ensure_not_symlink_or_special_io(path)?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let parent_existed = parent.exists();
    if !parent_existed {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let seq = SAFE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let mut file = open_opts.open(&tmp_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    }

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if let Err(e) = ensure_not_symlink_or_special_io(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    Ok(())
}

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
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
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
/// `0o600` permissions on Unix when `mode_600` is `true`, calls `sync_all()`, re-verifies
/// `path` metadata, and atomically renames the temporary file into place.
pub fn atomic_write_checked(path: &Path, bytes: &[u8], mode_600: bool) -> Result<(), ToolError> {
    ensure_not_symlink_or_special(path)?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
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
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(ToolError::new(
                ErrorKind::Internal,
                format!("failed to set 0600 permissions on '{}': {e}", tmp_path.display()),
            ));
        }
    }

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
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

/// RAII exclusive workspace lockfile guard for `.cli-anything.lock`.
///
/// Enforces mutual exclusion both across threads within the same process (via a
/// realpath-keyed `Mutex<BTreeSet<PathBuf>>` registry) and across processes (via an
/// `0o600` advisory OS file lock via [`File::try_lock`]). Releases both automatically
/// on [`Drop`].
#[derive(Debug)]
pub struct WorkspaceLock {
    lock_path: PathBuf,
    _file: File,
}

fn release_registry_entry(lock_path: &Path) {
    let mut guard = HELD_LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.remove(lock_path);
}

impl WorkspaceLock {
    /// Acquires an exclusive workspace lock at `<ws_dir>/.cli-anything.lock`.
    ///
    /// Returns [`LockError::Busy`] (exit code `75` / `EX_TEMPFAIL`) when the workspace
    /// is already locked in-process or by another live process.
    pub fn acquire(ws_dir: &Path) -> Result<Self, LockError> {
        use std::io::{Seek, SeekFrom};

        fs::create_dir_all(ws_dir).map_err(|source| LockError::Io {
            path: ws_dir.to_path_buf(),
            source,
        })?;

        let canonical_ws = fs::canonicalize(ws_dir).unwrap_or_else(|_| ws_dir.to_path_buf());
        let lock_path = canonical_ws.join(".cli-anything.lock");

        {
            let mut guard = HELD_LOCKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !guard.insert(lock_path.clone()) {
                return Err(LockError::Busy { path: lock_path });
            }
        }

        let mut open_opts = OpenOptions::new();
        open_opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
            if UNIX_OPEN_REGULAR_FLAGS != 0 {
                open_opts.custom_flags(UNIX_OPEN_REGULAR_FLAGS);
            }
        }

        let mut locked_file = None;
        for _ in 0..8 {
            #[cfg(unix)]
            if UNIX_OPEN_REGULAR_FLAGS == 0 {
                match fs::symlink_metadata(&lock_path) {
                    Ok(meta) if !meta.file_type().is_file() => {
                        release_registry_entry(&lock_path);
                        return Err(LockError::Io {
                            path: lock_path,
                            source: io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "refusing to lock non-regular file or symlink",
                            ),
                        });
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(source) => {
                        release_registry_entry(&lock_path);
                        return Err(LockError::Io {
                            path: lock_path,
                            source,
                        });
                    }
                }
            }

            let file = match open_opts.open(&lock_path) {
                Ok(f) => f,
                Err(source) => {
                    release_registry_entry(&lock_path);
                    return Err(LockError::Io {
                        path: lock_path,
                        source,
                    });
                }
            };

            let fd_meta = match file.metadata() {
                Ok(m) => m,
                Err(source) => {
                    release_registry_entry(&lock_path);
                    return Err(LockError::Io {
                        path: lock_path,
                        source,
                    });
                }
            };
            if !fd_meta.file_type().is_file() {
                release_registry_entry(&lock_path);
                return Err(LockError::Io {
                    path: lock_path,
                    source: io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "refusing to lock non-regular file",
                    ),
                });
            }

            match file.try_lock() {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        match fs::symlink_metadata(&lock_path) {
                            Ok(path_meta)
                                if path_meta.dev() == fd_meta.dev()
                                    && path_meta.ino() == fd_meta.ino() => {}
                            Ok(_) => continue,
                            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                            Err(source) => {
                                release_registry_entry(&lock_path);
                                return Err(LockError::Io {
                                    path: lock_path,
                                    source,
                                });
                            }
                        }
                    }
                    locked_file = Some(file);
                    break;
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    release_registry_entry(&lock_path);
                    return Err(LockError::Busy { path: lock_path });
                }
                Err(std::fs::TryLockError::Error(source)) => {
                    release_registry_entry(&lock_path);
                    return Err(LockError::Io {
                        path: lock_path,
                        source,
                    });
                }
            }
        }

        let Some(mut file) = locked_file else {
            release_registry_entry(&lock_path);
            return Err(LockError::Busy { path: lock_path });
        };

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(source) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                let _ = fs::remove_file(&lock_path);
                drop(file);
                release_registry_entry(&lock_path);
                return Err(LockError::Io {
                    path: lock_path,
                    source,
                });
            }
        }

        let pid_line = format!("{}\n", std::process::id());
        if let Err(source) = file
            .set_len(0)
            .and_then(|()| file.seek(SeekFrom::Start(0)))
            .and_then(|_| file.write_all(pid_line.as_bytes()))
        {
            let _ = fs::remove_file(&lock_path);
            drop(file);
            release_registry_entry(&lock_path);
            return Err(LockError::Io {
                path: lock_path,
                source,
            });
        }

        Ok(Self {
            lock_path,
            _file: file,
        })
    }

    /// Returns the filesystem path of the held lockfile.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for WorkspaceLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
        release_registry_entry(&self.lock_path);
    }
}

/// Acquires an exclusive advisory lockfile `<ws_dir>/.cli-anything.lock` via
/// [`WorkspaceLock::acquire`].
///
/// Returns [`ErrorKind::Conflict`] if the workspace is already locked.
pub fn acquire_workspace_lock(ws_dir: &Path) -> Result<WorkspaceLock, ToolError> {
    WorkspaceLock::acquire(ws_dir).map_err(|err| match err {
        LockError::Busy { path } => ToolError::new(
            ErrorKind::Conflict,
            format!(
                "workspace '{}' is already locked by '{}'",
                ws_dir.display(),
                path.display()
            ),
        )
        .with_hint("Wait for the active operation to complete or remove a stale .cli-anything.lock"),
        LockError::Io { path, source } => ToolError::new(
            ErrorKind::Internal,
            format!("failed to create workspace lock '{}': {source}", path.display()),
        ),
    })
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

    let existing = match read_regular_bounded(&path, MAX_CHECKPOINTS_BYTES) {
        Ok(bytes) => String::from_utf8(bytes).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!("checkpoints file '{}' is not valid UTF-8: {e}", path.display()),
            )
        })?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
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
    let raw = match read_regular_bounded(&path, MAX_CHECKPOINTS_BYTES) {
        Ok(bytes) => String::from_utf8(bytes).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!("checkpoints file '{}' is not valid UTF-8: {e}", path.display()),
            )
        })?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    static UNIT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = UNIT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cli-anything-safefile-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn open_read_regular_rejects_planted_symlink() {
        let dir = temp_dir("symlink");
        let real_file = dir.join("real.txt");
        fs::write(&real_file, b"hello regular").unwrap();

        let link = dir.join("planted_link.txt");
        std::os::unix::fs::symlink(&real_file, &link).unwrap();

        // Regular file succeeds
        let data = read_regular_bounded(&real_file, 1024).unwrap();
        assert_eq!(data, b"hello regular");

        // Planted symlink is rejected atomically via O_NOFOLLOW
        let err = open_read_regular(&link).unwrap_err();
        assert!(
            err.kind() != io::ErrorKind::NotFound,
            "expected symlink refusal, got: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_read_regular_rejects_planted_fifo_without_hanging() {
        let dir = temp_dir("fifo");
        let fifo_path = dir.join("planted.fifo");

        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo binary must be available on Unix");
        assert!(status.success(), "mkfifo failed with status: {status}");

        let start = Instant::now();
        let err = open_read_regular(&fifo_path).unwrap_err();
        let elapsed = start.elapsed();

        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            elapsed < Duration::from_secs(1),
            "FIFO rejection must not block (took {elapsed:?})"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_regular_bounded_enforces_size_limit_and_rejects_dir() {
        let dir = temp_dir("bounded");
        let file = dir.join("data.bin");
        fs::write(&file, vec![0x42u8; 128]).unwrap();

        assert_eq!(read_regular_bounded(&file, 128).unwrap().len(), 128);
        let err = read_regular_bounded(&file, 64).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let dir_err = open_read_regular(&dir).unwrap_err();
        assert_eq!(dir_err.kind(), io::ErrorKind::InvalidInput);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_private_sets_private_modes_and_rejects_symlinks() {
        let dir = temp_dir("private");
        let nested_dir = dir.join("vault");
        let target = nested_dir.join("secret.json");

        write_atomic_private(&target, b"{\"ok\":true}\n").unwrap();
        assert_eq!(read_regular_bounded(&target, 1024).unwrap(), b"{\"ok\":true}\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "parent directory must be 0o700");

            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "private file must be 0o600");

            let link = nested_dir.join("evil-link.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err = write_atomic_private(&link, b"overwrite").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn workspace_lock_rejects_concurrent_acquisition_and_releases_on_drop() {
        let dir = temp_dir("lock");
        let ws = dir.join("ws");

        {
            let lock = WorkspaceLock::acquire(&ws).unwrap();
            assert!(lock.lock_path().is_file());

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(lock.lock_path()).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "lockfile must be 0o600");
            }

            let err = WorkspaceLock::acquire(&ws).unwrap_err();
            assert_eq!(err.exit_code(), EX_TEMPFAIL);
            assert!(matches!(err, LockError::Busy { .. }));
        }

        assert!(!ws.join(".cli-anything.lock").exists());
        let lock2 = WorkspaceLock::acquire(&ws).unwrap();
        assert!(lock2.lock_path().is_file());
        drop(lock2);
        assert!(!ws.join(".cli-anything.lock").exists());

        // Simulate a crashed process that left an unlocked .cli-anything.lock behind.
        fs::write(ws.join(".cli-anything.lock"), b"999999\n").unwrap();
        let recovered = WorkspaceLock::acquire(&ws).unwrap();
        assert!(recovered.lock_path().is_file());
        drop(recovered);
        assert!(!ws.join(".cli-anything.lock").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn read_input_bounded_allows_symlink_and_rejects_planted_fifo() {
        let dir = temp_dir("input-bounded");
        let real = dir.join("spec.json");
        fs::write(&real, b"{\"openapi\":\"3.1.0\"}").unwrap();
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        // User-supplied symlinks to regular files are allowed.
        let bytes = read_input_bounded(&link, 1024).unwrap();
        assert_eq!(bytes, b"{\"openapi\":\"3.1.0\"}");

        // Planted FIFOs are still rejected immediately without hanging.
        let fifo = dir.join("planted.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo must be available on Unix");
        assert!(status.success(), "mkfifo failed");
        let err = read_input_bounded(&fifo, 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let _ = fs::remove_dir_all(&dir);
    }
}
