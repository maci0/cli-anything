#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 5: Dogfooded `clig.dev` + `clispec` v0.3 CLI binary for `cli-anything`.

mod output;
mod schema;
mod update;

use clap::error::ErrorKind as ClapErrorKind;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use cli_anything_codegen::{SkillBudget, lint_skill};
use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::{CliSpecDocument, PolicyMode, render_usage_kdl, validate_clispec};
use cli_anything_wire::{NormalizerConfig, diff_exchanges, load_cassette_jsonl};
use output::{
    OutputArg, ResolvedFormat, color_enabled, format_error_for_stderr, resolve_format,
    write_rendered,
};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use std::sync::atomic::{AtomicBool, Ordering};

/// Declared non-error outcome exit code (code 1 = check failed or diff found).
const OUTCOME_FAILED_OR_DIFF: u8 = 1;

/// Temporary failure exit code (`EX_TEMPFAIL`, sysexits.h) for lock contention.
const EX_TEMPFAIL: u8 = 75;

/// Guards against emitting duplicate or conflicting diagnostics after a broken pipe (`EPIPE`).
static BROKEN_PIPE_SEEN: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Parser)]
#[command(
    name = "cli-anything",
    version,
    about = "Compile authorized web/mobile/desktop captures or API specs into clig + clispec v0.3 wire-faithful Rust CLIs and minimal-word agent skills.",
    after_help = "Offline introspection (zero auth): run `cli-anything schema [subpath]` for exact command flags, types, and exit codes."
)]
struct Cli {
    /// Output format (auto: text on TTY, json when piped; explicit -o text always wins).
    #[arg(short = 'o', long = "output", global = true, value_enum, default_value_t = OutputArg::Auto)]
    output: OutputArg,

    /// Hidden alias for `--output json`.
    #[arg(long = "json", global = true, hide = true)]
    json: bool,

    /// Suppress non-error diagnostics on stderr.
    #[arg(short = 'q', long = "quiet", global = true)]
    quiet: bool,

    /// Force non-interactive mode even on a TTY.
    #[arg(long = "no-input", global = true)]
    no_input: bool,

    /// Block any mutating command before execution.
    #[arg(long = "read-only", global = true)]
    read_only: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum PolicyArg {
    #[default]
    #[value(name = "clean-room")]
    CleanRoom,
    #[value(name = "authorized-deep")]
    AuthorizedDeep,
}

impl From<PolicyArg> for PolicyMode {
    fn from(value: PolicyArg) -> Self {
        match value {
            PolicyArg::CleanRoom => Self::CleanRoom,
            PolicyArg::AuthorizedDeep => Self::AuthorizedDeep,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ShellArg {
    Bash,
    Zsh,
    Fish,
    Powershell,
    Elvish,
}

impl From<ShellArg> for clap_complete::Shell {
    fn from(value: ShellArg) -> Self {
        match value {
            ShellArg::Bash => Self::Bash,
            ShellArg::Zsh => Self::Zsh,
            ShellArg::Fish => Self::Fish,
            ShellArg::Powershell => Self::PowerShell,
            ShellArg::Elvish => Self::Elvish,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Output cli-anything's own clispec v0.3 document (offline, zero auth)
    Schema {
        /// Optional command prefix tokens to filter schema commands
        subpath: Vec<String>,
    },

    /// Check local toolchain, policy defaults, and offline replay readiness
    Doctor,

    /// Inspect a target capture, API spec, or authorized bundle without writing files
    Inspect {
        /// Path to HAR 1.2 capture, OpenAPI spec, JS bundle, or target artifact
        path: PathBuf,
        /// Authorization policy mode
        #[arg(long, value_enum, default_value_t = PolicyArg::CleanRoom)]
        policy: PolicyArg,
    },

    /// Scrub capture/spec or live web URL into redacted cassettes, evidence ledger, TargetSpec IR, and clispec workspace
    Synthesize {
        /// Input HAR 1.2 capture, OpenAPI JSON specification, or live http(s):// web URL
        input: PathBuf,
        /// Generated CLI binary name
        #[arg(long)]
        name: String,
        /// Output workspace directory
        #[arg(long)]
        out: PathBuf,
        /// Authorization policy mode
        #[arg(long, value_enum, default_value_t = PolicyArg::CleanRoom)]
        policy: PolicyArg,
        /// Safely probe up to 6 parameter-free GET endpoints on live web URLs to infer JSON schemas and cassettes
        #[arg(long)]
        probe_get: bool,
        /// Also analyze scripts of this same-origin page (path or URL; repeatable)
        #[arg(long = "page")]
        pages: Vec<String>,
        /// Leave out endpoints under this path prefix, e.g. /api/admin (repeatable)
        #[arg(long = "exclude-path")]
        exclude_paths: Vec<String>,
        /// Maximum JS bundles to fetch from a live web URL
        #[arg(long, default_value_t = 48, value_parser = clap::value_parser!(u16).range(1..=512))]
        max_bundles: u16,
        /// Time budget in seconds for fetching a live web URL's pages and bundles
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u16).range(1..=1800))]
        max_crawl_secs: u16,
    },

    /// Generate standalone Rust CLI, minimal SKILL.md, usage.kdl, opencli.json, and tests from workspace
    Generate {
        /// Workspace directory created by synthesize
        ws_dir: PathBuf,
    },

    /// Replay workspace cassettes against the local offline replay server to verify wire parity
    Replay {
        /// Workspace directory containing cassettes
        ws_dir: PathBuf,
        /// Run deterministic chaos fault-injection matrix (rate limit, auth expiry, truncated body)
        #[arg(long)]
        chaos: bool,
    },

    /// Run byte and semantic wire diff between two JSONL cassettes (exit 1 when diffs exist)
    Diff {
        /// Path to expected baseline .cassette.jsonl
        expected_cassette: PathBuf,
        /// Path to actual .cassette.jsonl
        actual_cassette: PathBuf,
        /// Ignore JSON object key ordering differences
        #[arg(long)]
        normalize_key_order: bool,
        /// Allow wire headers to appear in any order
        #[arg(long)]
        no_strict_header_order: bool,
    },

    /// Validate and score a clispec v0.3 JSON document or live CLI binary (0-100; exit 1 on failure)
    Score {
        /// Path to clispec v0.3 JSON file (or '-' for stdin), or path to CLI binary when --binary is set
        target: PathBuf,
        /// Probe a compiled CLI binary black-box at runtime in addition to static schema scoring
        #[arg(long)]
        binary: bool,
        /// Treat advisory lint warnings as failures (exit 1)
        #[arg(long)]
        strict: bool,
    },

    /// Lint a SKILL.md for minimal-word token budget, command accuracy, and secret/path hygiene
    #[command(name = "skill-lint")]
    SkillLint {
        /// Path to SKILL.md file
        skill_md_path: PathBuf,
        /// Optional clispec v0.3 JSON file to verify documented commands against
        #[arg(long)]
        schema: Option<PathBuf>,
        /// Maximum allowed body word count
        #[arg(long, default_value_t = 200)]
        max_words: usize,
        /// Maximum allowed estimated body token count
        #[arg(long, default_value_t = 450)]
        max_tokens: usize,
    },

    /// Run offline deterministic skill evaluation suite against a workspace (exit 1 on failure)
    #[command(name = "skill-eval")]
    SkillEval {
        /// Workspace directory to evaluate
        ws_dir: PathBuf,
    },

    /// Run all 5 deterministic verification gates against a synthesized workspace
    Gate {
        /// Workspace directory to verify
        ws_dir: PathBuf,
    },

    /// Classify upstream vs generated-CLI wire drift for a workspace (exit 1 if drift detected)
    Drift {
        /// Workspace directory containing baseline cassettes
        ws_dir: PathBuf,
        /// Optional candidate .cassette.jsonl to compare against baseline
        #[arg(long)]
        candidate: Option<PathBuf>,
    },

    /// Run read-only shadow comparison of workspace exchanges against primary and candidate URLs (exit 1 on mismatches)
    Shadow {
        /// Workspace directory containing recorded exchanges
        ws_dir: PathBuf,
        /// Primary base URL
        #[arg(long)]
        primary: String,
        /// Candidate base URL
        #[arg(long)]
        candidate: String,
    },

    /// Incrementally fuse new capture/spec coverage or run a bounded coding-agent refinement loop
    Refine {
        /// Existing workspace directory
        ws_dir: PathBuf,
        /// Optional path to new HAR, OpenAPI, GraphQL, D-Bus, or SDEF input
        new_input: Option<PathBuf>,
        /// Optional coding-agent shell command to execute in a bounded refinement loop
        #[arg(long)]
        agent: Option<String>,
        /// Maximum refinement rounds when --agent is set (1..=10)
        #[arg(long, default_value_t = 3)]
        rounds: usize,
        /// Authorization policy mode
        #[arg(long, value_enum, default_value_t = PolicyArg::CleanRoom)]
        policy: PolicyArg,
    },

    /// Install an agent SKILL.md directory across coding-agent clients (claude-code, codex, gemini, opencode, cursor, npx-skills)
    Setup {
        /// Directory containing SKILL.md (and optional references/)
        skill_dir: PathBuf,
        /// Destination project or root directory
        #[arg(long)]
        dest: PathBuf,
        /// Comma-separated client targets (defaults to all supported clients)
        #[arg(long, value_delimiter = ',')]
        clients: Vec<String>,
        /// Preview planned installations without writing files
        #[arg(long)]
        dry_run: bool,
    },

    /// Manage persistent workspace synthesis and refinement rules
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },

    /// Inspect or waive verification obligations and residual unknowns for a workspace
    #[command(args_conflicts_with_subcommands = true)]
    Obligations {
        #[command(subcommand)]
        action: Option<ObligationsAction>,
        /// Workspace directory containing obligations.toml
        ws_dir: Option<PathBuf>,
        /// Exit with outcome code 1 if any obligations remain pending
        #[arg(long)]
        check: bool,
    },

    /// Inspect workspace MCP and WASM plugin declarations
    Plugins {
        #[command(subcommand)]
        action: PluginsAction,
    },

    /// Emit distribution, release workflow, Homebrew/mise, CycloneDX SBOM, and registry artifacts for a workspace
    Dist {
        /// Workspace directory to package
        ws_dir: PathBuf,
    },

    /// Build and manage deterministic CLI registry indexes
    Registry {
        #[command(subcommand)]
        action: RegistryAction,
    },

    /// Capture or import wire traffic into a synthesized workspace
    Capture {
        #[command(subcommand)]
        action: CaptureAction,
    },

    /// Plant deterministic wire, clispec, and skill mutations to prove verification gates catch them
    Selftest,

    /// Start scoped JSON-RPC 2.0 MCP stdio server (honors CLI_ANYTHING_MCP_FAMILIES)
    Mcp {
        /// Comma-separated tool families to expose (e.g. inspect,verify)
        #[arg(long)]
        families: Option<String>,
    },

    /// Generate shell completion script (opaque output unaffected by -o)
    Completions {
        /// Target shell
        #[arg(value_enum)]
        shell: ShellArg,
    },

    /// Render companion jdx/usage KDL specification (opaque output unaffected by -o)
    #[command(name = "usage-spec")]
    UsageSpec,

    /// Print version and build mode metadata (text or JSON)
    Version,

    /// Check for and install the latest verified GitHub release (alias: upgrade)
    #[command(alias = "upgrade")]
    Update {
        /// Check for a newer release without downloading or replacing the binary
        #[arg(long)]
        check: bool,
        /// Reinstall even when the running version is current
        #[arg(long)]
        force: bool,
        /// Install a specific release tag (e.g. v0.5.0)
        #[arg(long = "version")]
        target_version: Option<String>,
        /// GitHub repository in OWNER/REPO format
        #[arg(long, default_value = update::DEFAULT_REPO)]
        repo: String,
    },
}

#[derive(Debug, Subcommand)]
enum RulesAction {
    /// Append a persistent rule to workspace rules.jsonl
    Add {
        /// Workspace directory
        ws_dir: PathBuf,
        /// Rule text to preserve across refinements
        text: String,
    },
    /// List persistent rules in workspace rules.jsonl
    List {
        /// Workspace directory
        ws_dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum ObligationsAction {
    /// Check workspace obligations and exit 1 if any remain pending
    Check {
        /// Workspace directory containing obligations.toml
        ws_dir: PathBuf,
    },
    /// Record an explicit human waiver for a pending obligation
    Waive {
        /// Workspace directory containing obligations.toml
        ws_dir: PathBuf,
        /// Obligation identifier to waive
        id: String,
        /// Human justification for the waiver
        #[arg(long)]
        reason: String,
    },
}

#[derive(Debug, Subcommand)]
enum PluginsAction {
    /// List configured MCP and WASM plugins in a workspace
    List {
        /// Workspace directory
        ws_dir: PathBuf,
    },
    /// Verify plugin SHA-256 digests, WASM magic bytes, consent policy, and runtime availability
    Verify {
        /// Workspace directory
        ws_dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum RegistryAction {
    /// Build a deterministic registry.json index from one or more workspaces
    Build {
        /// Output path for generated registry.json
        #[arg(long)]
        out: PathBuf,
        /// One or more synthesized workspace directories
        #[arg(required = true)]
        ws_dirs: Vec<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum CaptureAction {
    /// Import a PCAP/PCAPNG packet capture into a scrubbed workspace
    Pcap {
        /// Path to .pcap or .pcapng file
        pcap_path: PathBuf,
        /// Generated CLI binary name
        #[arg(long)]
        name: String,
        /// Output workspace directory
        #[arg(long)]
        out: PathBuf,
    },
    /// Import a Chrome DevTools Protocol (CDP) NDJSON network log into a scrubbed workspace
    Cdp {
        /// Path to CDP NDJSON event log
        cdp_jsonl: PathBuf,
        /// Generated CLI binary name
        #[arg(long)]
        name: String,
        /// Output workspace directory
        #[arg(long)]
        out: PathBuf,
    },
    /// Capture live HTTP traffic via local reverse proxy into a scrubbed workspace
    Proxy {
        /// Upstream base URL to forward requests to
        #[arg(long)]
        upstream: String,
        /// Local listen address (e.g. 127.0.0.1:0 or 127.0.0.1:8080)
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        /// Stop capturing after recording this many requests
        #[arg(long, default_value_t = 1)]
        max_requests: usize,
        /// Generated CLI binary name
        #[arg(long)]
        name: String,
        /// Output workspace directory
        #[arg(long)]
        out: PathBuf,
    },
    /// Attach to a live Chrome DevTools Protocol (CDP) WebSocket URL and capture traffic into a scrubbed workspace
    Browser {
        /// Live CDP WebSocket URL (e.g. ws://127.0.0.1:9222/devtools/page/...)
        ws_url: String,
        /// Generated CLI binary name
        #[arg(long)]
        name: String,
        /// Output workspace directory
        #[arg(long)]
        out: PathBuf,
        /// Maximum CDP events to capture before closing
        #[arg(long, default_value_t = 50)]
        max_events: usize,
        /// Maximum capture timeout in milliseconds
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
    },
    /// Generate a local development CA certificate and 0o600 private key in a workspace
    #[command(name = "dev-ca")]
    DevCa {
        /// Workspace directory where state/dev-ca.crt and state/dev-ca.key will be written
        ws_dir: PathBuf,
        /// Common Name (CN) for the generated development CA certificate
        #[arg(long, default_value = "cli-anything Dev CA")]
        common_name: String,
    },
}

fn main() -> ExitCode {
    let raw_argv: Vec<String> = std::env::args().skip(1).collect();
    if raw_argv.len() == 1 && matches!(raw_argv[0].as_str(), "--version" | "-V") {
        let _ = writeln!(io::stdout(), "cli-anything {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let is_tty = io::stdout().is_terminal();
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => return handle_clap_error(err, &raw_argv, is_tty),
    };

    let resolved = resolve_format(cli.output, cli.json, is_tty);
    let ui = ui_capabilities(is_tty, cli.no_input);
    let ansi = ui.color_enabled && color_enabled(is_tty);
    let _ = (ui.tui_enabled, ui.motion_enabled);

    match dispatch(cli, resolved, ansi) {
        Ok(code) => code,
        Err(err) => {
            if is_broken_pipe_tool_error(&err) {
                let _ = mark_broken_pipe_once();
                return ExitCode::SUCCESS;
            }
            if !BROKEN_PIPE_SEEN.load(Ordering::Acquire) {
                let scrubbed_err = scrub_tool_error_privacy(err);
                let formatted = format_error_for_stderr(&scrubbed_err, resolved);
                let _ = writeln!(io::stderr(), "{formatted}");
                return ExitCode::from(exit_code_for_error(&scrubbed_err));
            }
            ExitCode::from(exit_code_for_error(&err))
        }
    }
}

fn scrub_tool_error_privacy(mut err: ToolError) -> ToolError {
    let home = std::env::var("HOME").ok();
    err.message = cli_anything_wire::redact::scrub_privacy_text(&err.message, home.as_deref());
    if let Some(hint) = err.hint.take() {
        err.hint = Some(cli_anything_wire::redact::scrub_privacy_text(
            &hint,
            home.as_deref(),
        ));
    }
    err
}

fn handle_clap_error(err: clap::Error, raw_argv: &[String], is_tty: bool) -> ExitCode {
    match err.kind() {
        ClapErrorKind::DisplayHelp | ClapErrorKind::DisplayVersion => {
            let _ = err.print();
            ExitCode::SUCCESS
        }
        _ => {
            let fmt = if json_requested(raw_argv) {
                ResolvedFormat::Json
            } else {
                infer_format_from_raw_args(raw_argv, is_tty)
            };
            let msg = err
                .to_string()
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            let tool_err = scrub_tool_error_privacy(
                ToolError::new(ErrorKind::Usage, msg)
                    .with_hint("Run `cli-anything --help` or `cli-anything schema` for usage"),
            );
            let formatted = format_error_for_stderr(&tool_err, fmt);
            let _ = writeln!(io::stderr(), "{formatted}");
            ExitCode::from(tool_err.exit_code() as u8)
        }
    }
}

/// Pre-parse JSON intent scanner over raw `argv` (stopping at `--`).
///
/// Recognizes `--json`, `--json=true`, `--json=false`, `-o json`, `-ojson`,
/// `--output json`, `--output=json`, `--format json`, and `--format=json`
/// with last-flag-wins semantics so clap parse failures still emit a single-line
/// JSON error envelope on `stderr`.
fn json_requested(raw_argv: &[String]) -> bool {
    let mut requested = false;
    let mut idx = 0usize;
    while idx < raw_argv.len() {
        let a = raw_argv[idx].as_str();
        if a == "--" {
            break;
        }
        if a == "--json" || a.eq_ignore_ascii_case("--json=true") {
            requested = true;
        } else if a.eq_ignore_ascii_case("--json=false") {
            requested = false;
        } else if a == "-o" || a == "--output" || a == "--format" {
            if let Some(val) = raw_argv.get(idx + 1) {
                requested = val.eq_ignore_ascii_case("json");
                idx += 1;
            }
        } else if let Some(val) = a.strip_prefix("-o")
            && !val.is_empty()
        {
            requested = val.eq_ignore_ascii_case("json");
        } else if let Some(val) = a
            .strip_prefix("--output=")
            .or_else(|| a.strip_prefix("--format="))
        {
            requested = val.eq_ignore_ascii_case("json");
        }
        idx += 1;
    }
    requested
}

/// Best-effort format detection when clap parsing fails so structured callers still get
/// a single-line JSON error envelope on stderr.
fn infer_format_from_raw_args(args: &[String], is_tty: bool) -> ResolvedFormat {
    let mut explicit_output = OutputArg::Auto;
    let mut json_alias = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx].as_str();
        if a == "--" {
            break;
        }
        if a == "--json" || a.eq_ignore_ascii_case("--json=true") {
            json_alias = true;
        } else if a.eq_ignore_ascii_case("--json=false") {
            json_alias = false;
        } else if a == "-o" || a == "--output" || a == "--format" {
            if let Some(val) = args.get(idx + 1)
                && let Ok(parsed) = OutputArg::from_str(val, true)
            {
                explicit_output = parsed;
            }
            idx += 1;
        } else if let Some(val) = a.strip_prefix("-o")
            && !val.is_empty()
            && let Ok(parsed) = OutputArg::from_str(val, true)
        {
            explicit_output = parsed;
        } else if let Some(val) = a
            .strip_prefix("--output=")
            .or_else(|| a.strip_prefix("--format="))
            && let Ok(parsed) = OutputArg::from_str(val, true)
        {
            explicit_output = parsed;
        }
        idx += 1;
    }
    resolve_format(explicit_output, json_alias, is_tty)
}

/// Returns `"debug"` under `cfg!(debug_assertions)` and `"release"` otherwise.
fn build_mode() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

fn version_payload() -> serde_json::Value {
    serde_json::json!({
        "name": "cli-anything",
        "version": env!("CARGO_PKG_VERSION"),
        "build_mode": build_mode(),
    })
}

/// Terminal UI presentation capabilities honoring `NO_TUI`, `NO_MOTION`, `REDUCED_MOTION`,
/// `NO_COLOR`, `TERM=dumb`, TTY state, and `--no-input`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UiCapabilities {
    tui_enabled: bool,
    motion_enabled: bool,
    color_enabled: bool,
}

fn env_flag_enabled<F>(name: &str, get_env: &F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    get_env(name).is_some_and(|v| {
        let t = v.trim();
        !t.is_empty()
            && !t.eq_ignore_ascii_case("0")
            && !t.eq_ignore_ascii_case("false")
            && !t.eq_ignore_ascii_case("no")
    })
}

fn ui_capabilities_with<F>(is_tty: bool, no_input: bool, get_env: F) -> UiCapabilities
where
    F: Fn(&str) -> Option<String>,
{
    let no_tui = !is_tty || no_input || env_flag_enabled("NO_TUI", &get_env);
    let no_motion = !is_tty
        || env_flag_enabled("NO_MOTION", &get_env)
        || env_flag_enabled("REDUCED_MOTION", &get_env);
    let no_color = !is_tty
        || get_env("NO_COLOR").is_some()
        || get_env("TERM").is_some_and(|t| t == "dumb");
    UiCapabilities {
        tui_enabled: !no_tui,
        motion_enabled: !no_motion,
        color_enabled: !no_color,
    }
}

fn ui_capabilities(is_tty: bool, no_input: bool) -> UiCapabilities {
    ui_capabilities_with(is_tty, no_input, |k| std::env::var(k).ok())
}

fn is_broken_pipe_tool_error(err: &ToolError) -> bool {
    err.kind == ErrorKind::Internal
        && (err.message.contains("Broken pipe")
            || err.message.contains("broken pipe")
            || err.message.contains("os error 32"))
}

fn mark_broken_pipe_once() -> bool {
    !BROKEN_PIPE_SEEN.swap(true, Ordering::AcqRel)
}

fn exit_code_for_error(err: &ToolError) -> u8 {
    let is_lock_contention = err
        .details
        .as_ref()
        .and_then(|d| d.get("lock_busy"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || err.message.to_ascii_lowercase().contains("lock busy");
    if is_lock_contention {
        EX_TEMPFAIL
    } else {
        err.exit_code().clamp(1, 125) as u8
    }
}

fn dispatch(cli: Cli, resolved: ResolvedFormat, ansi: bool) -> Result<ExitCode, ToolError> {
    let mut stdout = io::stdout().lock();
    let _ = (cli.quiet, cli.no_input);

    match cli.command {
        Commands::Schema { subpath } => {
            let doc = schema::own_clispec();
            let prefix = subpath.join(" ");
            let filtered = doc.filter_subtree(&prefix);
            if !prefix.trim().is_empty() && filtered.commands.is_empty() {
                return Err(ToolError::new(
                    ErrorKind::NotFound,
                    format!("no command matched schema subpath '{}'", prefix.trim()),
                )
                .with_hint("Run `cli-anything schema` with no arguments to list all commands"));
            }
            let schema_fmt = if cli.output == OutputArg::Auto && !cli.json {
                ResolvedFormat::Json
            } else {
                resolved
            };
            write_rendered(&mut stdout, &filtered, schema_fmt, ansi)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Doctor => {
            let report = cli_anything_engine::doctor_report();
            let exit = if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(OUTCOME_FAILED_OR_DIFF)
            };
            write_rendered(&mut stdout, &report, resolved, ansi)?;
            Ok(exit)
        }

        Commands::Inspect { path, policy } => {
            let summary = cli_anything_inspect::inspect_path(&path, policy.into())?;
            write_rendered(&mut stdout, &summary, resolved, ansi)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Synthesize {
            input,
            name,
            out,
            policy,
            probe_get,
            pages,
            exclude_paths,
            max_bundles,
            max_crawl_secs,
        } => {
            enforce_not_read_only(cli.read_only, "synthesize")?;
            let web = cli_anything_inspect::WebFrontendOptions {
                probe_get,
                extra_pages: pages,
                exclude_paths,
                max_bundles: usize::from(max_bundles),
                max_crawl_duration_ms: u64::from(max_crawl_secs) * 1000,
                ..Default::default()
            };
            let result = cli_anything_engine::workspace::synthesize_workspace_with_web_options(
                &input,
                &name,
                &out,
                policy.into(),
                &web,
            )?;
            write_rendered(&mut stdout, &result, resolved, ansi)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Generate { ws_dir } => {
            enforce_not_read_only(cli.read_only, "generate")?;
            let artifacts = cli_anything_engine::generate_for_workspace(&ws_dir)?;
            write_rendered(&mut stdout, &artifacts, resolved, ansi)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Replay { ws_dir, chaos } => {
            let report = if chaos {
                cli_anything_engine::replay_workspace_chaos(&ws_dir)?
            } else {
                cli_anything_engine::replay_workspace_cassettes(&ws_dir)?
            };
            let exit = if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(OUTCOME_FAILED_OR_DIFF)
            };
            write_rendered(&mut stdout, &report, resolved, ansi)?;
            Ok(exit)
        }

        Commands::Diff {
            expected_cassette,
            actual_cassette,
            normalize_key_order,
            no_strict_header_order,
        } => {
            let expected = load_cassette_jsonl(&expected_cassette)?;
            let actual = load_cassette_jsonl(&actual_cassette)?;
            let cfg = NormalizerConfig {
                json_key_order: normalize_key_order,
                strict_header_order: !no_strict_header_order,
                ..NormalizerConfig::default()
            };
            let report = diff_exchanges(&expected, &actual, &cfg);
            let exit = if report.matched {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(OUTCOME_FAILED_OR_DIFF)
            };
            write_rendered(&mut stdout, &report, resolved, ansi)?;
            Ok(exit)
        }

        Commands::Score {
            target,
            binary,
            strict,
        } => {
            if binary {
                let card = cli_anything_engine::score_binary(&target)?;
                let failed = !card.passed || (strict && card.static_report.warning_count > 0);
                write_rendered(&mut stdout, &card, resolved, ansi)?;
                Ok(if failed {
                    ExitCode::from(OUTCOME_FAILED_OR_DIFF)
                } else {
                    ExitCode::SUCCESS
                })
            } else {
                let report = if target == Path::new("-") {
                    let mut buf = String::new();
                    io::stdin().read_to_string(&mut buf).map_err(|e| {
                        ToolError::new(ErrorKind::Usage, format!("failed to read stdin: {e}"))
                    })?;
                    let doc: CliSpecDocument = serde_json::from_str(&buf).map_err(|e| {
                        ToolError::new(
                            ErrorKind::Usage,
                            format!("invalid clispec JSON on stdin: {e}"),
                        )
                    })?;
                    validate_clispec(&doc)
                } else {
                    cli_anything_engine::score_clispec_file(&target)?
                };
                let failed = !report.valid || (strict && report.warning_count > 0);
                write_rendered(&mut stdout, &report, resolved, ansi)?;
                Ok(if failed {
                    ExitCode::from(OUTCOME_FAILED_OR_DIFF)
                } else {
                    ExitCode::SUCCESS
                })
            }
        }

        Commands::SkillLint {
            skill_md_path,
            schema: schema_path,
            max_words,
            max_tokens,
        } => {
            let content = fs::read_to_string(&skill_md_path).map_err(|e| {
                ToolError::new(
                    ErrorKind::NotFound,
                    format!("cannot read skill file '{}': {e}", skill_md_path.display()),
                )
            })?;
            let clispec = match schema_path {
                Some(path) => {
                    let raw = fs::read_to_string(&path).map_err(|e| {
                        ToolError::new(
                            ErrorKind::NotFound,
                            format!("cannot read schema file '{}': {e}", path.display()),
                        )
                    })?;
                    let doc: CliSpecDocument = serde_json::from_str(&raw).map_err(|e| {
                        ToolError::new(
                            ErrorKind::Usage,
                            format!("invalid clispec JSON in '{}': {e}", path.display()),
                        )
                    })?;
                    Some(doc)
                }
                None => None,
            };
            let budget = SkillBudget {
                max_body_words: max_words,
                max_body_tokens: max_tokens,
                ..SkillBudget::default()
            };
            let report = lint_skill(&content, clispec.as_ref(), &budget);
            let exit = if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(OUTCOME_FAILED_OR_DIFF)
            };
            write_rendered(&mut stdout, &report, resolved, ansi)?;
            Ok(exit)
        }

        Commands::SkillEval { ws_dir } => {
            let report = cli_anything_engine::run_workspace_skill_eval(&ws_dir)?;
            let exit = if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(OUTCOME_FAILED_OR_DIFF)
            };
            write_rendered(&mut stdout, &report, resolved, ansi)?;
            Ok(exit)
        }

        Commands::Gate { ws_dir } => {
            let report = cli_anything_engine::run_workspace_gate(&ws_dir)?;
            let exit = if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(OUTCOME_FAILED_OR_DIFF)
            };
            write_rendered(&mut stdout, &report, resolved, ansi)?;
            Ok(exit)
        }

        Commands::Drift { ws_dir, candidate } => {
            let report = cli_anything_engine::run_workspace_drift(&ws_dir, candidate.as_deref())?;
            let exit = if report.has_drift {
                ExitCode::from(OUTCOME_FAILED_OR_DIFF)
            } else {
                ExitCode::SUCCESS
            };
            write_rendered(&mut stdout, &report, resolved, ansi)?;
            Ok(exit)
        }

        Commands::Shadow {
            ws_dir,
            primary,
            candidate,
        } => {
            let report = cli_anything_engine::run_workspace_shadow(&ws_dir, &primary, &candidate)?;
            let exit = if report.mismatches.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(OUTCOME_FAILED_OR_DIFF)
            };
            write_rendered(&mut stdout, &report, resolved, ansi)?;
            Ok(exit)
        }

        Commands::Refine {
            ws_dir,
            new_input,
            agent,
            rounds,
            policy,
        } => {
            enforce_not_read_only(cli.read_only, "refine")?;
            match (new_input, agent) {
                (None, None) => Err(ToolError::new(
                    ErrorKind::Usage,
                    "refine requires either <new_input> or --agent <cmd>",
                )
                .with_hint(
                    "Pass a capture/spec path or `--agent <cmd>` (e.g. `cli-anything refine ./ws --agent 'claude -p ...'`)",
                )),
                (Some(input), None) => {
                    let report =
                        cli_anything_engine::refine_workspace(&ws_dir, &input, policy.into())?;
                    write_rendered(&mut stdout, &report, resolved, ansi)?;
                    Ok(ExitCode::SUCCESS)
                }
                (None, Some(cmd)) => {
                    let report = cli_anything_engine::refine_with_agent(&ws_dir, &cmd, rounds)?;
                    let exit = if report.passed {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(OUTCOME_FAILED_OR_DIFF)
                    };
                    write_rendered(&mut stdout, &report, resolved, ansi)?;
                    Ok(exit)
                }
                (Some(input), Some(cmd)) => {
                    let _ =
                        cli_anything_engine::refine_workspace(&ws_dir, &input, policy.into())?;
                    let report = cli_anything_engine::refine_with_agent(&ws_dir, &cmd, rounds)?;
                    let exit = if report.passed {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(OUTCOME_FAILED_OR_DIFF)
                    };
                    write_rendered(&mut stdout, &report, resolved, ansi)?;
                    Ok(exit)
                }
            }
        }

        Commands::Setup {
            skill_dir,
            dest,
            clients,
            dry_run,
        } => {
            if !dry_run {
                enforce_not_read_only(cli.read_only, "setup")?;
            }
            let resolved_clients: Vec<String> = if clients.is_empty() {
                vec![
                    "claude-code".to_string(),
                    "codex".to_string(),
                    "gemini".to_string(),
                    "opencode".to_string(),
                    "cursor".to_string(),
                    "npx-skills".to_string(),
                ]
            } else {
                clients
                    .into_iter()
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty())
                    .collect()
            };
            let report = cli_anything_engine::setup_agent_skill(
                &skill_dir,
                &dest,
                &resolved_clients,
                dry_run,
            )?;
            write_rendered(&mut stdout, &report, resolved, ansi)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Rules { action } => match action {
            RulesAction::Add { ws_dir, text } => {
                enforce_not_read_only(cli.read_only, "rules add")?;
                let entry = cli_anything_engine::add_workspace_rule(&ws_dir, &text)?;
                write_rendered(&mut stdout, &entry, resolved, ansi)?;
                Ok(ExitCode::SUCCESS)
            }
            RulesAction::List { ws_dir } => {
                let entries = cli_anything_engine::list_workspace_rules(&ws_dir)?;
                write_rendered(&mut stdout, &entries, resolved, ansi)?;
                Ok(ExitCode::SUCCESS)
            }
        },

        Commands::Obligations {
            action,
            ws_dir,
            check,
        } => match action {
            Some(ObligationsAction::Check { ws_dir }) => {
                let report = cli_anything_engine::workspace_obligations(&ws_dir)?;
                let exit = if !report.all_satisfied || report.pending_count > 0 {
                    ExitCode::from(OUTCOME_FAILED_OR_DIFF)
                } else {
                    ExitCode::SUCCESS
                };
                write_rendered(&mut stdout, &report, resolved, ansi)?;
                Ok(exit)
            }
            Some(ObligationsAction::Waive { ws_dir, id, reason }) => {
                enforce_not_read_only(cli.read_only, "obligations waive")?;
                let item = cli_anything_engine::waive_workspace_obligation(&ws_dir, &id, &reason)?;
                write_rendered(&mut stdout, &item, resolved, ansi)?;
                Ok(ExitCode::SUCCESS)
            }
            None => {
                let dir = ws_dir.ok_or_else(|| {
                    ToolError::new(
                        ErrorKind::Usage,
                        "missing workspace directory (or use `obligations check <ws_dir>` / `obligations waive <ws_dir> <id> --reason <text>`)",
                    )
                    .with_hint("Run `cli-anything obligations --help` for usage")
                })?;
                let report = cli_anything_engine::workspace_obligations(&dir)?;
                let exit = if check && (!report.all_satisfied || report.pending_count > 0) {
                    ExitCode::from(OUTCOME_FAILED_OR_DIFF)
                } else {
                    ExitCode::SUCCESS
                };
                write_rendered(&mut stdout, &report, resolved, ansi)?;
                Ok(exit)
            }
        },

        Commands::Plugins { action } => match action {
            PluginsAction::List { ws_dir } => {
                let report = cli_anything_engine::list_workspace_plugins(&ws_dir)?;
                write_rendered(&mut stdout, &report, resolved, ansi)?;
                Ok(ExitCode::SUCCESS)
            }
            PluginsAction::Verify { ws_dir } => {
                let report = cli_anything_engine::verify_workspace_plugins(&ws_dir)?;
                let exit = if report.passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(OUTCOME_FAILED_OR_DIFF)
                };
                write_rendered(&mut stdout, &report, resolved, ansi)?;
                Ok(exit)
            }
        },

        Commands::Dist { ws_dir } => {
            enforce_not_read_only(cli.read_only, "dist")?;
            let artifacts = cli_anything_engine::generate_workspace_dist(&ws_dir)?;
            write_rendered(&mut stdout, &artifacts, resolved, ansi)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Registry { action } => match action {
            RegistryAction::Build { out, ws_dirs } => {
                enforce_not_read_only(cli.read_only, "registry build")?;
                let report = cli_anything_engine::build_registry_index(&ws_dirs, &out)?;
                write_rendered(&mut stdout, &report, resolved, ansi)?;
                Ok(ExitCode::SUCCESS)
            }
        },

        Commands::Capture { action } => match action {
            CaptureAction::Pcap {
                pcap_path,
                name,
                out,
            } => {
                enforce_not_read_only(cli.read_only, "capture pcap")?;
                let result = cli_anything_engine::import_pcap_to_workspace(&pcap_path, &name, &out)?;
                write_rendered(&mut stdout, &result, resolved, ansi)?;
                Ok(ExitCode::SUCCESS)
            }
            CaptureAction::Cdp {
                cdp_jsonl,
                name,
                out,
            } => {
                enforce_not_read_only(cli.read_only, "capture cdp")?;
                let result =
                    cli_anything_engine::import_cdp_log_to_workspace(&cdp_jsonl, &name, &out)?;
                write_rendered(&mut stdout, &result, resolved, ansi)?;
                Ok(ExitCode::SUCCESS)
            }
            CaptureAction::Proxy {
                upstream,
                listen,
                max_requests,
                name,
                out,
            } => {
                enforce_not_read_only(cli.read_only, "capture proxy")?;
                let result = cli_anything_engine::capture_proxy_session(
                    &upstream,
                    &listen,
                    max_requests,
                    &name,
                    &out,
                )?;
                write_rendered(&mut stdout, &result, resolved, ansi)?;
                Ok(ExitCode::SUCCESS)
            }
            CaptureAction::Browser {
                ws_url,
                name,
                out,
                max_events,
                timeout_ms,
            } => {
                enforce_not_read_only(cli.read_only, "capture browser")?;
                let result = cli_anything_engine::capture_browser_cdp_session(
                    &ws_url,
                    max_events,
                    timeout_ms,
                    &name,
                    &out,
                )?;
                write_rendered(&mut stdout, &result, resolved, ansi)?;
                Ok(ExitCode::SUCCESS)
            }
            CaptureAction::DevCa {
                ws_dir,
                common_name,
            } => {
                enforce_not_read_only(cli.read_only, "capture dev-ca")?;
                let cert_path =
                    cli_anything_engine::generate_workspace_dev_ca(&ws_dir, &common_name)?;
                let key_path = ws_dir.join("state/dev-ca.key");
                let payload = serde_json::json!({
                    "workspace_dir": ws_dir,
                    "common_name": common_name,
                    "cert_path": cert_path,
                    "key_path": key_path,
                });
                write_rendered(&mut stdout, &payload, resolved, ansi)?;
                Ok(ExitCode::SUCCESS)
            }
        },

        Commands::Selftest => {
            let report = cli_anything_engine::run_full_selftest();
            let exit = if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(OUTCOME_FAILED_OR_DIFF)
            };
            write_rendered(&mut stdout, &report, resolved, ansi)?;
            Ok(exit)
        }

        Commands::Mcp { families } => {
            drop(stdout);
            let filter = parse_families_filter(families);
            cli_anything_mcp::run_stdio_server(filter.as_deref())?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Completions { shell } => {
            // Opaque output: untouched by `-o json`!
            let mut cmd = Cli::command();
            let shell_impl: clap_complete::Shell = shell.into();
            clap_complete::generate(shell_impl, &mut cmd, "cli-anything", &mut stdout);
            Ok(ExitCode::SUCCESS)
        }

        Commands::UsageSpec => {
            // Opaque output: untouched by `-o json`!
            let kdl = render_usage_kdl(&schema::own_clispec());
            if let Err(e) = stdout.write_all(kdl.as_bytes()) {
                if e.kind() == io::ErrorKind::BrokenPipe {
                    let _ = mark_broken_pipe_once();
                    return Ok(ExitCode::SUCCESS);
                }
                return Err(ToolError::new(
                    ErrorKind::Internal,
                    format!("failed to write usage spec: {e}"),
                ));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Version => {
            let payload = version_payload();
            write_rendered(&mut stdout, &payload, resolved, ansi)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Update {
            check,
            force,
            target_version,
            repo,
        } => {
            if !check {
                enforce_not_read_only(cli.read_only, "update")?;
            }
            let report = update::run_update(&repo, target_version.as_deref(), check, force)?;
            if resolved == ResolvedFormat::Text {
                let line = update::render_update_text(&report, check);
                writeln!(stdout, "{line}").map_err(|e| {
                    ToolError::new(ErrorKind::Internal, format!("failed to write output: {e}"))
                })?;
            } else {
                write_rendered(&mut stdout, &report, resolved, ansi)?;
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn enforce_not_read_only(read_only: bool, cmd_name: &str) -> Result<(), ToolError> {
    if read_only {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            format!("cannot execute mutating command '{cmd_name}' while --read-only is set"),
        )
        .with_hint("Re-run without --read-only to allow writing workspace artifacts"));
    }
    Ok(())
}

fn parse_families_filter(cli_arg: Option<String>) -> Option<Vec<String>> {
    let raw = cli_arg.or_else(|| std::env::var("CLI_ANYTHING_MCP_FAMILIES").ok())?;
    let items: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if items.is_empty() {
        None
    } else {
        Some(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn root_help_mentions_schema_command() {
        let mut cmd = Cli::command();
        let help = cmd.render_help().to_string();
        assert!(
            help.contains("schema"),
            "root --help must mention `schema`: {help}"
        );
    }

    #[test]
    fn global_args_work_before_and_after_subcommand() {
        let before = Cli::try_parse_from([
            "cli-anything",
            "-o",
            "toon",
            "--read-only",
            "--quiet",
            "--no-input",
            "doctor",
        ])
        .unwrap();
        assert_eq!(before.output, OutputArg::Toon);
        assert!(before.read_only);
        assert!(before.quiet);
        assert!(before.no_input);

        let after = Cli::try_parse_from([
            "cli-anything",
            "doctor",
            "-o",
            "yaml",
            "--read-only",
            "--json",
        ])
        .unwrap();
        assert_eq!(after.output, OutputArg::Yaml);
        assert!(after.read_only);
        assert!(after.json);
    }

    #[test]
    fn read_only_guard_returns_policy_denied_exit_10() {
        let err = enforce_not_read_only(true, "synthesize").unwrap_err();
        assert_eq!(err.kind, ErrorKind::PolicyDenied);
        assert_eq!(err.exit_code(), 10);
        assert!(enforce_not_read_only(false, "synthesize").is_ok());
    }

    #[test]
    fn parse_families_handles_csv_and_blanks() {
        assert_eq!(
            parse_families_filter(Some("inspect, verify ,".to_string())),
            Some(vec!["inspect".to_string(), "verify".to_string()])
        );
        assert_eq!(parse_families_filter(Some("  ,  ".to_string())), None);
    }

    #[test]
    fn engine_tool_registry_is_non_empty() {
        let tools = cli_anything_engine::all_tools();
        assert!(!tools.is_empty());
    }

    #[test]
    fn json_requested_scans_pre_parse_flags_and_stops_at_double_dash() {
        assert!(json_requested(&argv(&["--json", "--bogus"])));
        assert!(json_requested(&argv(&["--json=true", "unknown"])));
        assert!(json_requested(&argv(&["-o", "json", "--unknown"])));
        assert!(json_requested(&argv(&["-ojson", "--unknown"])));
        assert!(json_requested(&argv(&["--output=json", "bad"])));
        assert!(json_requested(&argv(&["--format=json", "bad"])));

        // Last flag wins: --json=false overrides earlier --json
        assert!(!json_requested(&argv(&["--json", "--json=false"])));
        assert!(!json_requested(&argv(&["--json", "-o", "text"])));
        assert!(!json_requested(&argv(&["--output=json", "--output=yaml"])));

        // Stop scanning at `--`
        assert!(!json_requested(&argv(&["doctor", "--", "--json"])));
        assert!(json_requested(&argv(&["--json", "--", "--json=false"])));
    }

    #[test]
    fn build_mode_and_version_payload_match_compile_profile() {
        let expected = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        assert_eq!(build_mode(), expected);

        let payload = version_payload();
        assert_eq!(payload["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(payload["build_mode"], expected);

        // Both JSON and text rendering include version and build_mode
        let json_out = output::render_value(&payload, ResolvedFormat::Json, false).unwrap();
        assert!(json_out.contains("\"version\""));
        assert!(json_out.contains("\"build_mode\""));
        let text_out = output::render_value(&payload, ResolvedFormat::Text, false).unwrap();
        assert!(text_out.contains("version:"));
        assert!(text_out.contains("build_mode:"));
    }

    #[test]
    fn ui_capabilities_honor_no_tui_no_motion_reduced_motion_and_no_color() {
        let clean = ui_capabilities_with(true, false, |_| None);
        assert!(clean.tui_enabled);
        assert!(clean.motion_enabled);
        assert!(clean.color_enabled);

        let no_tui = ui_capabilities_with(true, false, |k| {
            (k == "NO_TUI").then(|| "1".to_string())
        });
        assert!(!no_tui.tui_enabled);
        assert!(no_tui.motion_enabled);

        let no_motion = ui_capabilities_with(true, false, |k| {
            (k == "NO_MOTION").then(|| "true".to_string())
        });
        assert!(no_motion.tui_enabled);
        assert!(!no_motion.motion_enabled);

        let reduced_motion = ui_capabilities_with(true, false, |k| {
            (k == "REDUCED_MOTION").then(|| "1".to_string())
        });
        assert!(!reduced_motion.motion_enabled);

        let no_color = ui_capabilities_with(true, false, |k| {
            (k == "NO_COLOR").then(String::new)
        });
        assert!(!no_color.color_enabled);

        let non_tty = ui_capabilities_with(false, false, |_| None);
        assert!(!non_tty.tui_enabled);
        assert!(!non_tty.motion_enabled);
        assert!(!non_tty.color_enabled);
    }

    #[test]
    fn exit_code_maps_lock_contention_to_ex_tempfail_75() {
        assert_eq!(EX_TEMPFAIL, 75);
        let busy = ToolError::new(ErrorKind::Conflict, "workspace lock busy")
            .with_details(serde_json::json!({ "lock_busy": true }));
        assert_eq!(exit_code_for_error(&busy), 75);

        let usage = ToolError::new(ErrorKind::Usage, "bad flag");
        assert_eq!(exit_code_for_error(&usage), 2);
    }
}
