//! R4 Runtime Black-Box Conformance Prober (`score_binary`).
//!
//! Spawns a target CLI binary inside an isolated empty temporary `HOME` directory and
//! verifies `clispec` v0.3 schema conformance, zero filesystem writes on `schema`,
//! `--help` discoverability, ANSI-free piped `-o text`, structured `stderr` error
//! envelope exit-code parity, and `completions` opaque invariance.

use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::{
    CliSpecDocument, ConformanceFinding, ConformanceReport, Severity, validate_clispec,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static PROBE_HOME_SEQ: AtomicU64 = AtomicU64::new(0);

/// Result of a single runtime black-box conformance probe against a CLI binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeProbeResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Combined static `clispec` v0.3 + runtime black-box scorecard for a compiled binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryScorecard {
    pub binary: String,
    pub passed: bool,
    pub static_score: u8,
    pub runtime_score: u8,
    pub overall_score: u8,
    pub static_report: ConformanceReport,
    pub probes: Vec<RuntimeProbeResult>,
}

struct TempHomeGuard {
    dir: PathBuf,
}

impl TempHomeGuard {
    fn create() -> Result<Self, ToolError> {
        let seq = PROBE_HOME_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cli-anything-probe-home-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| {
            ToolError::new(
                ErrorKind::Internal,
                format!("failed to create isolated probe HOME '{}': {e}", dir.display()),
            )
        })?;
        Ok(Self { dir })
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempHomeGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Runs the black-box runtime + static conformance probe suite against `binary_path`.
pub fn score_binary(binary_path: &Path) -> Result<BinaryScorecard, ToolError> {
    if !binary_path.is_file() {
        return Err(ToolError::new(
            ErrorKind::NotFound,
            format!("target binary '{}' does not exist", binary_path.display()),
        ));
    }

    let iso_home = TempHomeGuard::create()?;
    let mut probes = Vec::with_capacity(5);

    // (a) `schema` exits 0, outputs valid clispec v0.3 JSON, and writes ZERO files into HOME.
    let schema_out = run_in_isolated_home(binary_path, &["schema"], iso_home.path())?;
    let home_entries_after_schema = count_dir_entries(iso_home.path())?;

    let mut parsed_doc: Option<CliSpecDocument> = None;
    let static_report = if !schema_out.status.success() {
        let stderr = String::from_utf8_lossy(&schema_out.stderr);
        probes.push(RuntimeProbeResult {
            name: "schema_offline_clean_home".to_string(),
            passed: false,
            detail: format!(
                "`schema` exited with {} (stderr: {})",
                schema_out.status,
                stderr.trim()
            ),
        });
        invalid_static_report("`schema` command failed to exit 0")
    } else {
        let stdout = String::from_utf8_lossy(&schema_out.stdout);
        match serde_json::from_str::<CliSpecDocument>(&stdout) {
            Ok(doc) => {
                let report = validate_clispec(&doc);
                let version_ok = doc.clispec == "0.3";
                let home_clean = home_entries_after_schema == 0;
                let probe_ok = version_ok && report.valid && home_clean;
                let detail = if probe_ok {
                    format!(
                        "clispec v{} valid (score {}/100), 0 files written to isolated HOME",
                        doc.clispec, report.score
                    )
                } else {
                    format!(
                        "clispec='{}', static_valid={}, home_entries={}",
                        doc.clispec, report.valid, home_entries_after_schema
                    )
                };
                probes.push(RuntimeProbeResult {
                    name: "schema_offline_clean_home".to_string(),
                    passed: probe_ok,
                    detail,
                });
                parsed_doc = Some(doc);
                report
            }
            Err(e) => {
                probes.push(RuntimeProbeResult {
                    name: "schema_offline_clean_home".to_string(),
                    passed: false,
                    detail: format!("`schema` stdout is not valid clispec v0.3 JSON: {e}"),
                });
                invalid_static_report(&format!("invalid clispec JSON from `schema`: {e}"))
            }
        }
    };

    // (b) `--help` mentions `schema`.
    let help_out = run_in_isolated_home(binary_path, &["--help"], iso_home.path())?;
    let help_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&help_out.stdout),
        String::from_utf8_lossy(&help_out.stderr)
    );
    let help_ok = help_out.status.success() && help_combined.contains("schema");
    probes.push(RuntimeProbeResult {
        name: "help_mentions_schema".to_string(),
        passed: help_ok,
        detail: if help_ok {
            "--help exited 0 and mentions `schema`".to_string()
        } else {
            format!(
                "--help status={}, mentions_schema={}",
                help_out.status,
                help_combined.contains("schema")
            )
        },
    });

    // (c) `-o text schema` piped produces 0 ANSI escapes.
    let text_out = run_in_isolated_home(binary_path, &["-o", "text", "schema"], iso_home.path())?;
    let text_stdout = String::from_utf8_lossy(&text_out.stdout);
    let text_stderr = String::from_utf8_lossy(&text_out.stderr);
    let has_ansi = text_stdout.contains('\x1b') || text_stderr.contains('\x1b');
    let text_ok = text_out.status.success() && !has_ansi;
    probes.push(RuntimeProbeResult {
        name: "text_mode_no_ansi".to_string(),
        passed: text_ok,
        detail: if text_ok {
            "-o text schema exited 0 with 0 ANSI escapes".to_string()
        } else {
            format!(
                "-o text schema status={}, has_ansi={has_ansi}",
                text_out.status
            )
        },
    });

    // (d) invalid subcommand with `-o json` exits non-zero and writes a valid single-line JSON
    //     `{"error":{"kind":...}}` on the last line of `stderr` whose `exit_code` matches the
    //     process exit code.
    let err_out = run_in_isolated_home(
        binary_path,
        &["-o", "json", "__nonexistent_subcommand_probe__"],
        iso_home.path(),
    )?;
    let exit_code = err_out.status.code();
    let stderr_str = String::from_utf8_lossy(&err_out.stderr);
    let last_line = stderr_str
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    let (err_ok, err_detail) = if err_out.status.success() {
        (
            false,
            "invalid subcommand unexpectedly exited 0".to_string(),
        )
    } else {
        match serde_json::from_str::<serde_json::Value>(last_line) {
            Ok(val) => {
                let err_obj = val.get("error");
                let has_kind = err_obj
                    .and_then(|e| e.get("kind"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|k| !k.is_empty());
                let json_exit = err_obj
                    .and_then(|e| e.get("exit_code"))
                    .and_then(serde_json::Value::as_i64);
                let code_matches = match (exit_code, json_exit) {
                    (Some(proc_code), Some(env_code)) => i64::from(proc_code) == env_code,
                    _ => false,
                };
                if has_kind && code_matches {
                    (
                        true,
                        format!(
                            "stderr last line valid JSON error envelope with matching exit_code={}",
                            exit_code.unwrap_or(-1)
                        ),
                    )
                } else {
                    (
                        false,
                        format!(
                            "envelope mismatch: has_kind={has_kind}, proc_exit={exit_code:?}, json_exit={json_exit:?}"
                        ),
                    )
                }
            }
            Err(e) => (
                false,
                format!("stderr last line is not valid JSON ({e}): '{last_line}'"),
            ),
        }
    };
    probes.push(RuntimeProbeResult {
        name: "structured_error_envelope".to_string(),
        passed: err_ok,
        detail: err_detail,
    });

    // (e) If `completions` command exists in schema, `completions bash` is byte-identical
    //     with and without `-o json` (`opaque` invariance).
    let has_completions = parsed_doc
        .as_ref()
        .is_some_and(|doc| doc.commands.iter().any(|c| c.name == "completions"));
    if has_completions {
        let comp_plain =
            run_in_isolated_home(binary_path, &["completions", "bash"], iso_home.path())?;
        let comp_json = run_in_isolated_home(
            binary_path,
            &["-o", "json", "completions", "bash"],
            iso_home.path(),
        )?;
        let comp_ok = comp_plain.status.success()
            && comp_json.status.success()
            && !comp_plain.stdout.is_empty()
            && comp_plain.stdout == comp_json.stdout;
        probes.push(RuntimeProbeResult {
            name: "completions_opaque_invariance".to_string(),
            passed: comp_ok,
            detail: if comp_ok {
                format!(
                    "completions bash byte-identical with and without -o json ({} bytes)",
                    comp_plain.stdout.len()
                )
            } else {
                format!(
                    "plain_ok={}, json_ok={}, plain_bytes={}, json_bytes={}, equal={}",
                    comp_plain.status.success(),
                    comp_json.status.success(),
                    comp_plain.stdout.len(),
                    comp_json.stdout.len(),
                    comp_plain.stdout == comp_json.stdout
                )
            },
        });
    }

    let passed_probes = probes.iter().filter(|p| p.passed).count();
    let runtime_score = ((passed_probes * 100) / probes.len().max(1)) as u8;
    let static_score = static_report.score;
    let overall_score = ((u16::from(static_score) + u16::from(runtime_score)) / 2) as u8;
    let passed = static_report.valid && probes.iter().all(|p| p.passed);

    Ok(BinaryScorecard {
        binary: binary_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("binary")
            .to_string(),
        passed,
        static_score,
        runtime_score,
        overall_score,
        static_report,
        probes,
    })
}

fn run_in_isolated_home(
    binary_path: &Path,
    args: &[&str],
    iso_home: &Path,
) -> Result<std::process::Output, ToolError> {
    Command::new(binary_path)
        .args(args)
        .env("HOME", iso_home)
        .env("XDG_CONFIG_HOME", iso_home)
        .env("XDG_DATA_HOME", iso_home)
        .env("XDG_CACHE_HOME", iso_home)
        .output()
        .map_err(|e| {
            ToolError::new(
                ErrorKind::Internal,
                format!("failed to execute '{}': {e}", binary_path.display()),
            )
        })
}

fn count_dir_entries(dir: &Path) -> Result<usize, ToolError> {
    let rd = fs::read_dir(dir).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to inspect isolated HOME '{}': {e}", dir.display()),
        )
    })?;
    Ok(rd.count())
}

fn invalid_static_report(message: &str) -> ConformanceReport {
    ConformanceReport {
        valid: false,
        score: 0,
        error_count: 1,
        warning_count: 0,
        findings: vec![ConformanceFinding {
            code: "RUN001".to_string(),
            severity: Severity::Error,
            path: "schema".to_string(),
            message: message.to_string(),
        }],
    }
}
