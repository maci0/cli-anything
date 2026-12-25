//! `cli-anything update` (alias `upgrade`): compare this build with the latest GitHub release
//! and, unless `--check`, atomically replace the running executable after SHA-256 verification
//! against `checksums.txt`.

use cli_anything_evidence::{ErrorKind, ToolError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_REPO: &str = "maci0/cli-anything";
const BIN_NAME: &str = "cli-anything";
const MAX_API_BYTES: usize = 2 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: usize = 64 * 1024;
const MAX_ASSET_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct UpdateReport {
    pub current: String,
    pub latest: String,
    pub changed: bool,
    pub url: String,
    pub installed_to: String,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Numeric(u64),
    AlphaNum(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Semver {
    triple: [u64; 3],
    prerelease: Vec<PreId>,
}

fn bare_version(v: &str) -> &str {
    v.strip_prefix('v').unwrap_or(v)
}

fn parse_u64_digits(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for b in part.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        let d = u64::from(b - b'0');
        acc = acc.checked_mul(10)?.checked_add(d)?;
    }
    Some(acc)
}

/// Strictly parses `major[.minor[.patch]]` with optional `-pre` and/or `+build` suffix
/// per SemVer 2.0.0. Rejects empty suffixes after `-` or `+` and non-digit core components.
fn parse_version(raw: &str) -> Option<Semver> {
    let v = bare_version(raw.trim());
    if v.is_empty() {
        return None;
    }

    let before_build = if let Some((head, build)) = v.split_once('+') {
        if build.is_empty()
            || build.split('.').any(|seg| {
                seg.is_empty()
                    || !seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        head
    } else {
        v
    };

    let (core, prerelease) = if let Some((head, pre)) = before_build.split_once('-') {
        if pre.is_empty() {
            return None;
        }
        let mut ids = Vec::new();
        for seg in pre.split('.') {
            if seg.is_empty()
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return None;
            }
            if seg.bytes().all(|b| b.is_ascii_digit()) {
                ids.push(PreId::Numeric(parse_u64_digits(seg)?));
            } else {
                ids.push(PreId::AlphaNum(seg.to_string()));
            }
        }
        (head, ids)
    } else {
        (before_build, Vec::new())
    };

    if core.is_empty() {
        return None;
    }

    let mut triple = [0u64; 3];
    for (count, part) in core.split('.').enumerate() {
        if count >= 3 {
            return None;
        }
        triple[count] = parse_u64_digits(part)?;
    }
    Some(Semver { triple, prerelease })
}

/// Returns `true` if `latest` is strictly newer than `running`.
pub fn is_newer_release(running: &str, latest: &str) -> bool {
    match (parse_version(running), parse_version(latest)) {
        (Some(a), Some(b)) => compare_semver(&a, &b) == Ordering::Less,
        _ => bare_version(running.trim()) != bare_version(latest.trim()),
    }
}

fn compare_semver(a: &Semver, b: &Semver) -> Ordering {
    for (x, y) in a.triple.iter().zip(b.triple.iter()) {
        match x.cmp(y) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    // SemVer 2.0.0 §11.3: a normal version has higher precedence than a pre-release version.
    match (a.prerelease.is_empty(), b.prerelease.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    // SemVer 2.0.0 §11.4: compare dot-separated pre-release identifiers left to right.
    for (x, y) in a.prerelease.iter().zip(b.prerelease.iter()) {
        let ord = match (x, y) {
            (PreId::Numeric(nx), PreId::Numeric(ny)) => nx.cmp(ny),
            (PreId::Numeric(_), PreId::AlphaNum(_)) => Ordering::Less,
            (PreId::AlphaNum(_), PreId::Numeric(_)) => Ordering::Greater,
            (PreId::AlphaNum(sx), PreId::AlphaNum(sy)) => sx.cmp(sy),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.prerelease.len().cmp(&b.prerelease.len())
}

fn validate_repo(repo: &str) -> Result<&str, ToolError> {
    let trimmed = repo.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("invalid --repo '{repo}': expected OWNER/REPO"),
        ));
    };
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s != "."
            && !s.contains("..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_seg(owner) || !valid_seg(name) || name.contains('/') {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("invalid --repo '{repo}': expected OWNER/REPO"),
        ));
    }
    Ok(trimmed)
}

fn validate_tag(tag: &str) -> Result<String, ToolError> {
    let trimmed = tag.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
    {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("invalid --version tag '{tag}'"),
        ));
    }
    if trimmed.starts_with('v') {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("v{trimmed}"))
    }
}

fn current_asset_name() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = std::env::consts::ARCH;
    format!("{BIN_NAME}-{os}-{arch}")
}

fn is_trusted_release_url(url: &str) -> bool {
    url.starts_with("https://github.com/")
        || url.starts_with("https://objects.githubusercontent.com/")
        || url.starts_with("https://release-assets.githubusercontent.com/")
}

fn parse_checksum_for_asset(checksums: &str, asset_name: &str) -> Option<String> {
    for line in checksums.lines() {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(file) = parts.next() else {
            continue;
        };
        let clean_file = file.trim_start_matches('*');
        if clean_file == asset_name
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn curl_get_bytes(url: &str, accept: Option<&str>, max_bytes: usize) -> Result<Vec<u8>, ToolError> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--max-redirs",
        "5",
        "--connect-timeout",
        "15",
        "--max-time",
        "120",
        "--max-filesize",
        &max_bytes.to_string(),
        "-A",
        concat!("cli-anything/", env!("CARGO_PKG_VERSION")),
    ]);
    if let Some(acc) = accept {
        cmd.args(["-H", &format!("Accept: {acc}")]);
    }
    cmd.arg("--");
    cmd.arg(url);

    let output = cmd.output().map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to execute curl for '{url}': {e}"),
        )
        .with_hint("Ensure `curl` is installed and on PATH")
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let snippet = stderr.trim();
        return Err(ToolError::new(
            ErrorKind::Network,
            format!(
                "download failed for '{url}' (exit {:?}): {}",
                output.status.code(),
                if snippet.is_empty() {
                    "HTTP or transport error"
                } else {
                    snippet
                }
            ),
        ));
    }
    if output.stdout.len() > max_bytes {
        return Err(ToolError::new(
            ErrorKind::Network,
            format!("response from '{url}' exceeded {max_bytes}-byte limit"),
        ));
    }
    Ok(output.stdout)
}

fn atomic_replace_executable(target_exe: &Path, new_bytes: &[u8]) -> Result<(), ToolError> {
    let parent = target_exe.parent().ok_or_else(|| {
        ToolError::new(
            ErrorKind::Internal,
            format!("cannot resolve parent directory for '{}'", target_exe.display()),
        )
    })?;

    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());

    let mut created: Option<(PathBuf, fs::File)> = None;
    for attempt in 0..64u32 {
        let tmp_name = format!(".{BIN_NAME}.update.{pid}.{nanos}.{attempt}.tmp");
        let candidate = parent.join(tmp_name);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(ToolError::new(
                    ErrorKind::Internal,
                    format!(
                        "failed to stage executable replacement for '{}': {e}",
                        target_exe.display()
                    ),
                )
                .with_hint("Check write permissions on the install directory or run install.sh"));
            }
        }
    }

    let Some((tmp_path, mut file)) = created else {
        return Err(ToolError::new(
            ErrorKind::Internal,
            format!(
                "failed to allocate unique temp file in '{}' after 64 attempts",
                parent.display()
            ),
        ));
    };

    let write_res = (|| -> Result<(), std::io::Error> {
        file.write_all(new_bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        drop(file);
        fs::rename(&tmp_path, target_exe)?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ToolError::new(
            ErrorKind::Internal,
            format!(
                "failed to replace executable '{}': {e}",
                target_exe.display()
            ),
        )
        .with_hint("Check write permissions on the install directory or run install.sh"));
    }
    Ok(())
}

pub fn run_update(
    repo: &str,
    target_version: Option<&str>,
    check_only: bool,
    force: bool,
) -> Result<UpdateReport, ToolError> {
    let repo = validate_repo(repo)?;
    let api_url = match target_version {
        Some(v) => {
            let tag = validate_tag(v)?;
            format!("https://api.github.com/repos/{repo}/releases/tags/{tag}")
        }
        None => format!("https://api.github.com/repos/{repo}/releases/latest"),
    };

    let raw_json = curl_get_bytes(&api_url, Some("application/vnd.github+json"), MAX_API_BYTES)?;
    let release: GithubRelease = serde_json::from_slice(&raw_json).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("invalid GitHub release metadata from '{api_url}': {e}"),
        )
    })?;

    let current = env!("CARGO_PKG_VERSION").to_string();
    let newer = is_newer_release(&current, &release.tag_name);

    if check_only || (!newer && !force && target_version.is_none()) {
        return Ok(UpdateReport {
            current,
            latest: release.tag_name,
            changed: false,
            url: release.html_url,
            installed_to: String::new(),
        });
    }

    let asset_name = current_asset_name();
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == asset_name)
        .ok_or_else(|| {
            ToolError::new(
                ErrorKind::NotFound,
                format!(
                    "release '{}' has no prebuilt asset '{asset_name}'",
                    release.tag_name
                ),
            )
            .with_hint(format!(
                "Build from source with: cargo install --git https://github.com/{repo} --locked {BIN_NAME}"
            ))
        })?;
    let checksums_asset = release
        .assets
        .iter()
        .find(|a| a.name == "checksums.txt")
        .ok_or_else(|| {
            ToolError::new(
                ErrorKind::NotFound,
                format!(
                    "release '{}' is missing checksums.txt; refusing unverified update",
                    release.tag_name
                ),
            )
        })?;

    if !is_trusted_release_url(&asset.browser_download_url)
        || !is_trusted_release_url(&checksums_asset.browser_download_url)
    {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            "refusing to download release asset from untrusted host",
        ));
    }

    let checksums_bytes = curl_get_bytes(
        &checksums_asset.browser_download_url,
        None,
        MAX_CHECKSUMS_BYTES,
    )?;
    let checksums_text = String::from_utf8_lossy(&checksums_bytes);
    let expected_sha = parse_checksum_for_asset(&checksums_text, &asset_name).ok_or_else(|| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("checksums.txt does not contain a valid SHA-256 entry for '{asset_name}'"),
        )
    })?;

    let binary_bytes = curl_get_bytes(&asset.browser_download_url, None, MAX_ASSET_BYTES)?;
    let actual_sha = sha256_hex(&binary_bytes);
    if actual_sha != expected_sha {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            format!(
                "SHA-256 mismatch for '{asset_name}': expected {expected_sha}, got {actual_sha}"
            ),
        ));
    }

    let exe_path: PathBuf = std::env::current_exe().map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("cannot resolve running executable path: {e}"),
        )
    })?;
    let canonical_exe = fs::canonicalize(&exe_path).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!(
                "cannot canonicalize running executable path '{}': {e}",
                exe_path.display()
            ),
        )
    })?;
    atomic_replace_executable(&canonical_exe, &binary_bytes)?;

    Ok(UpdateReport {
        current,
        latest: release.tag_name,
        changed: true,
        url: release.html_url,
        installed_to: canonical_exe.display().to_string(),
    })
}

pub fn render_update_text(report: &UpdateReport, check_only: bool) -> String {
    if report.changed {
        format!("Installed {} to {}", report.latest, report.installed_to)
    } else if is_newer_release(&report.current, &report.latest) {
        if check_only && !report.url.is_empty() {
            format!(
                "New release: {} (running {})\n{}",
                report.latest, report.current, report.url
            )
        } else {
            format!("New release: {} (running {})", report.latest, report.current)
        }
    } else {
        format!(
            "{BIN_NAME} {} is current (latest release: {})",
            report.current, report.latest
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_ordering() {
        assert!(is_newer_release("0.5.0", "v0.6.0"));
        assert!(is_newer_release("0.5.0-rc.1", "v0.5.0"));
        assert!(!is_newer_release("0.5.0", "v0.5.0"));
        assert!(!is_newer_release("0.5.0", "v0.4.9"));
        assert!(parse_version("v1_0.0.0").is_none());
        assert!(parse_version("+1.0.0").is_none());
    }

    #[test]
    fn semver_prerelease_precedence_and_empty_suffix_rejection() {
        // SemVer 2.0.0 §11 pre-release identifier comparison
        assert!(is_newer_release("0.5.0-rc.1", "0.5.0-rc.2"));
        assert!(is_newer_release("0.5.0-rc.2", "0.5.0-rc.10"));
        assert!(is_newer_release("0.5.0-rc.2", "0.5.0"));
        assert!(!is_newer_release("0.5.0-rc.2", "0.5.0-rc.1"));
        assert!(!is_newer_release("0.5.0", "0.5.0-rc.1"));
        assert!(is_newer_release("1.0.0-alpha", "1.0.0-alpha.1"));
        assert!(is_newer_release("1.0.0-alpha.1", "1.0.0-alpha.beta"));
        assert!(is_newer_release("1.0.0-alpha.beta", "1.0.0-beta"));
        assert!(is_newer_release("1.0.0-beta.2", "1.0.0-beta.11"));
        assert!(is_newer_release("1.0.0-1", "1.0.0-alpha"));
        // Build metadata does not affect precedence
        assert!(!is_newer_release("0.5.0+build.1", "0.5.0+build.2"));
        assert!(is_newer_release("0.5.0-rc.1+build.1", "0.5.0-rc.2+build.1"));

        // Reject empty suffixes after '-' or '+'
        assert!(parse_version("0.5.0-").is_none());
        assert!(parse_version("0.5.0+").is_none());
        assert!(parse_version("0.5.0-rc.1+").is_none());
        assert!(parse_version("0.5.0-rc..1").is_none());
        assert!(parse_version("0.5.0+build..1").is_none());
    }

    #[test]
    fn checksum_parser_matches_exact_asset_and_rejects_malformed() {
        let valid_hash = "a".repeat(64);
        let body = format!("{valid_hash}  cli-anything-linux-x86_64\nnotahash  other\n");
        assert_eq!(
            parse_checksum_for_asset(&body, "cli-anything-linux-x86_64").as_deref(),
            Some(valid_hash.as_str())
        );
        assert!(parse_checksum_for_asset(&body, "other").is_none());
        assert!(parse_checksum_for_asset(&body, "missing").is_none());
    }

    #[test]
    fn repo_and_tag_validation_rejects_traversal() {
        assert!(validate_repo("maci0/cli-anything").is_ok());
        assert!(validate_repo("../evil/repo").is_err());
        assert!(validate_repo("just-one").is_err());
        assert!(validate_repo("./repo").is_err());
        assert!(validate_repo("owner/.").is_err());
        assert_eq!(validate_tag("0.5.0").ok().as_deref(), Some("v0.5.0"));
        assert_eq!(validate_tag("v0.5.0").ok().as_deref(), Some("v0.5.0"));
        assert!(validate_tag("../v0.5.0").is_err());
        assert!(validate_tag(".").is_err());
    }
}
