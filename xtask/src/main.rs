#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Zero-dependency workspace governance and CI task runner (`cargo xtask <cmd>`).
//!
//! Enforces strict L0-L5 crate layering, scans workspace files for unredacted secrets,
//! validates `cli-anything`'s own `clispec` v0.3 schema and `SKILL.md` token budget,
//! and runs the full local CI verification suite.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Strict acyclic workspace layering DAG:
/// `evidence(L0a=0) < ir(L0b=1) < wire(L1a=2) < inspect(L1b=3) < codegen(L2=4, L0-only) < engine(L3=5) < mcp(L4=6) < cli-anything(L5=7)`.
struct LayerSpec {
    name: &'static str,
    label: &'static str,
    rank: u8,
    max_dep_rank: Option<u8>,
}

const LAYER_TABLE: &[LayerSpec] = &[
    LayerSpec {
        name: "cli-anything-evidence",
        label: "L0a",
        rank: 0,
        max_dep_rank: None,
    },
    LayerSpec {
        name: "cli-anything-ir",
        label: "L0b",
        rank: 1,
        max_dep_rank: None,
    },
    LayerSpec {
        name: "cli-anything-wire",
        label: "L1a",
        rank: 2,
        max_dep_rank: None,
    },
    LayerSpec {
        name: "cli-anything-inspect",
        label: "L1b",
        rank: 3,
        max_dep_rank: None,
    },
    LayerSpec {
        name: "cli-anything-codegen",
        label: "L2",
        rank: 4,
        // Codegen must remain pure L0-only (evidence/ir); never depend on L1 wire/inspect.
        max_dep_rank: Some(1),
    },
    LayerSpec {
        name: "cli-anything-engine",
        label: "L3",
        rank: 5,
        max_dep_rank: None,
    },
    LayerSpec {
        name: "cli-anything-mcp",
        label: "L4",
        rank: 6,
        max_dep_rank: None,
    },
    LayerSpec {
        name: "cli-anything",
        label: "L5",
        rank: 7,
        max_dep_rank: None,
    },
];

/// Directories skipped during workspace secret scanning.
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules"];

/// Explicit synthetic test fixtures that intentionally embed dummy tokens to test
/// secret scrubbing, SigV4 test vectors, and mutation selftests.
const SECRET_SCAN_ALLOWLIST: &[&str] = &[
    "fixtures/sample-todo.har",
    "crates/cli-anything-engine/src/lib.rs",
    "crates/cli-anything-engine/src/telemetry.rs",
    "crates/cli-anything-wire/src/cdp_protocol.rs",
    "crates/cli-anything-wire/src/dev_ca.rs",
    "crates/cli-anything-wire/src/pcap.rs",
    "crates/cli-anything-wire/src/proxy.rs",
    "crates/cli-anything-wire/src/selftest.rs",
    "crates/cli-anything-wire/src/signing.rs",
];

/// Canonical documented environment variables allowed to be read in production source under `crates/` and `apps/`.
const ENV_SURFACE_ALLOWLIST: &[&str] = &[
    "CLI_ANYTHING_MCP_FAMILIES",
    "CLI_ANYTHING_TELEMETRY",
    "CLI_ANYTHING_WORKSPACE",
    "CLI_ANYTHING_TASK_MD",
    "NO_COLOR",
    "NO_TUI",
    "NO_MOTION",
    "REDUCED_MOTION",
    "CLICOLOR",
    "CLICOLOR_FORCE",
    "TERM",
    "PATH",
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
];

/// Allowlisted SPDX license expressions for workspace and member Cargo manifests.
const LICENSE_ALLOWLIST: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "MIT OR Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "Unicode-3.0",
    "BSL-1.0",
    "MPL-2.0",
    "0BSD",
];

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };

    if matches!(cmd, "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let root = repo_root();
    let result = match cmd {
        "layers" => run_layers(&root),
        "secrets" => run_secrets(&root),
        "env-surface" => run_env_surface(&root),
        "deps" => run_deps(&root),
        "docs-check" => run_docs_check(&root),
        "schemas" => run_schemas(&root),
        "contracts" => run_contracts(&root),
        "repro-check" => run_repro_check(&root),
        "sbom" => run_sbom(&root),
        "ci" => run_ci(&root),
        other => {
            eprintln!("xtask: unknown command '{other}'");
            print_usage();
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("xtask error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!("cli-anything workspace task runner");
    println!();
    println!("USAGE:");
    println!("    cargo xtask <COMMAND>");
    println!();
    println!("COMMANDS:");
    println!("    layers       Enforce strict downward crate layering (L0a < L0b < L1a < L1b < L2 < L3 < L4 < L5)");
    println!("    secrets      Scan workspace files for unredacted JWTs, API keys, and PEM private keys");
    println!("    env-surface  Audit crates/ and apps/ for undocumented env::var/env::var_os reads");
    println!("    deps         Verify 40-char SHA-pinned GitHub Actions, SPDX licenses, and zero unused workspace deps");
    println!("    docs-check   Verify CLAUDE.md symlink, threat-model pointers, CLI/env docs parity, and CHANGELOG.md");
    println!("    schemas      Validate cli-anything's own clispec v0.3 schema and SKILL.md");
    println!("    contracts    Verify bidirectional parity between `cli-anything schema` and `--help`");
    println!("    repro-check  Verify two-tree byte-for-byte SHA-256 determinism across synthesize/generate/dist");
    println!("    sbom         Emit zero-dependency CycloneDX 1.5 SBOM to target/sbom.cdx.json");
    println!("    ci           Run full verification pipeline (layers, secrets, env-surface, deps, docs-check, clippy, test, schemas, contracts, repro-check, selftest, score --binary)");
}

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or(manifest_dir)
}

fn layer_spec(crate_name: &str) -> Option<&'static LayerSpec> {
    LAYER_TABLE.iter().find(|spec| spec.name == crate_name)
}

fn run_layers(root: &Path) -> Result<(), String> {
    println!("==> [xtask layers] Checking strict L0..L5 crate dependency DAG");
    let mut manifests = Vec::new();
    for dir_name in ["crates", "apps"] {
        let dir = root.join(dir_name);
        if !dir.is_dir() {
            continue;
        }
        let entries = fs::read_dir(&dir)
            .map_err(|e| format!("failed to read '{}': {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("failed to inspect dir entry: {e}"))?;
            let manifest = entry.path().join("Cargo.toml");
            if manifest.is_file() {
                manifests.push(manifest);
            }
        }
    }
    manifests.sort();

    if manifests.is_empty() {
        return Err("no Cargo.toml manifests found under crates/ or apps/".to_string());
    }

    let mut violations = Vec::new();
    let mut checked = 0usize;

    for manifest in &manifests {
        let content = fs::read_to_string(manifest)
            .map_err(|e| format!("failed to read '{}': {e}", manifest.display()))?;
        let parsed = parse_manifest(&content, manifest)?;
        let Some(pkg_spec) = layer_spec(&parsed.name) else {
            violations.push(format!(
                "unregistered crate '{}' in {} (register it in xtask/src/main.rs)",
                parsed.name,
                rel_display(root, manifest)
            ));
            continue;
        };
        checked += 1;

        for dep in &parsed.dependencies {
            if let Some(dep_spec) = layer_spec(dep) {
                if dep_spec.rank >= pkg_spec.rank {
                    let relation = if dep_spec.rank == pkg_spec.rank {
                        "lateral"
                    } else {
                        "upward"
                    };
                    violations.push(format!(
                        "forbidden {relation} dependency: '{}' ({}, rank {}) -> '{}' ({}, rank {}) in {}",
                        parsed.name,
                        pkg_spec.label,
                        pkg_spec.rank,
                        dep,
                        dep_spec.label,
                        dep_spec.rank,
                        rel_display(root, manifest)
                    ));
                } else if let Some(max_rank) = pkg_spec.max_dep_rank
                    && dep_spec.rank > max_rank
                {
                    violations.push(format!(
                        "forbidden dependency: '{}' ({}) may only depend on ranks <= {max_rank}, found '{}' ({}, rank {}) in {}",
                        parsed.name,
                        pkg_spec.label,
                        dep,
                        dep_spec.label,
                        dep_spec.rank,
                        rel_display(root, manifest)
                    ));
                }
            }
        }
    }

    if !violations.is_empty() {
        for v in &violations {
            eprintln!("  FAIL: {v}");
        }
        return Err(format!(
            "layer check failed with {} violation(s)",
            violations.len()
        ));
    }

    println!(
        "layers: OK ({checked} crates verified against strict L0a < L0b < L1a < L1b < L2 < L3 < L4 < L5)"
    );
    Ok(())
}

#[derive(Debug, Default)]
struct ParsedManifest {
    name: String,
    dependencies: Vec<String>,
}

/// Minimal deterministic Cargo.toml parser extracting `[package].name` and
/// dependency crate names from `[dependencies]` / `[build-dependencies]`.
fn parse_manifest(content: &str, path: &Path) -> Result<ParsedManifest, String> {
    let mut out = ParsedManifest::default();
    let mut section = String::new();
    let mut pending_sub_dep: Option<(String, Option<String>)> = None;

    let flush_sub_dep = |out: &mut ParsedManifest, pending: &mut Option<(String, Option<String>)>| {
        if let Some((alias, pkg_override)) = pending.take() {
            let resolved = pkg_override.unwrap_or(alias);
            if !resolved.is_empty() && !out.dependencies.contains(&resolved) {
                out.dependencies.push(resolved);
            }
        }
    };

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush_sub_dep(&mut out, &mut pending_sub_dep);
            section = line[1..line.len() - 1].trim().to_string();
            if let Some(sub) = section
                .strip_prefix("dependencies.")
                .or_else(|| section.strip_prefix("build-dependencies."))
            {
                let dep_key = unquote_toml_string(sub.trim());
                if !dep_key.is_empty() {
                    pending_sub_dep = Some((dep_key, None));
                }
            }
            continue;
        }

        if section == "package" {
            if let Some((key, val)) = line.split_once('=')
                && key.trim() == "name"
            {
                out.name = unquote_toml_string(val.trim());
            }
        } else if section == "dependencies"
            || section == "build-dependencies"
            || section.ends_with(".dependencies")
            || section.ends_with(".build-dependencies")
        {
            if let Some((raw_key, raw_val)) = line.split_once('=') {
                let dep_key = normalize_dep_key(raw_key.trim());
                if !dep_key.is_empty() {
                    let actual_pkg = extract_inline_package_override(raw_val).unwrap_or(dep_key);
                    out.dependencies.push(actual_pkg);
                }
            }
        } else if let Some((_, pkg_override)) = pending_sub_dep.as_mut()
            && let Some((key, val)) = line.split_once('=')
            && key.trim() == "package"
        {
            let actual = unquote_toml_string(val.trim());
            if !actual.is_empty() {
                *pkg_override = Some(actual);
            }
        }
    }

    flush_sub_dep(&mut out, &mut pending_sub_dep);

    if out.name.is_empty() {
        return Err(format!(
            "missing [package].name in '{}'",
            path.display()
        ));
    }

    Ok(out)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_toml_string(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_dep_key(raw_key: &str) -> String {
    // Handles dotted keys like `cli-anything-ir.workspace = true`
    let first = raw_key.split('.').next().unwrap_or(raw_key).trim();
    unquote_toml_string(first)
}

fn extract_inline_package_override(raw_val: &str) -> Option<String> {
    let trimmed = raw_val.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let inner = trimmed.trim_start_matches('{').trim_end_matches('}');
    for part in inner.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == "package"
        {
            let pkg = unquote_toml_string(v.trim());
            if !pkg.is_empty() {
                return Some(pkg);
            }
        }
    }
    None
}

fn run_secrets(root: &Path) -> Result<(), String> {
    println!("==> [xtask secrets] Scanning workspace for unredacted secret material");
    let mut files = Vec::new();
    collect_files(root, root, &mut files)?;
    files.sort();

    let mut findings = Vec::new();
    let mut scanned = 0usize;

    for rel in &files {
        let rel_norm = rel.to_string_lossy().replace('\\', "/");
        if SECRET_SCAN_ALLOWLIST.contains(&rel_norm.as_str()) {
            continue;
        }
        let abs = root.join(rel);
        let Ok(bytes) = fs::read(&abs) else {
            continue;
        };
        if bytes.contains(&0) {
            continue;
        }
        let Ok(content) = String::from_utf8(bytes) else {
            continue;
        };
        scanned += 1;

        for (line_idx, line) in content.lines().enumerate() {
            for kind in scan_line_for_secrets(line) {
                findings.push(format!("{rel_norm}:{}: detected {kind}", line_idx + 1));
            }
        }
    }

    if !findings.is_empty() {
        for f in &findings {
            eprintln!("  FAIL: {f}");
        }
        return Err(format!(
            "secret scan failed with {} hit(s)",
            findings.len()
        ));
    }

    println!("secrets: OK ({scanned} files scanned, 0 hits)");
    Ok(())
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read directory entry: {e}"))?;
        let path = entry.path();
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;

        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if SKIP_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            collect_files(root, &path, out)?;
        } else if file_type.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

/// Pure-`std` deterministic secret pattern scanner for JWTs, GitHub tokens,
/// AWS access keys, Stripe live keys, and PEM private keys.
fn scan_line_for_secrets(line: &str) -> Vec<&'static str> {
    let mut hits = Vec::new();
    if contains_jwt(line) {
        hits.push("raw JWT token");
    }
    if contains_github_token(line) {
        hits.push("GitHub token");
    }
    if contains_aws_access_key(line) {
        hits.push("AWS access key");
    }
    if contains_stripe_live_key(line) {
        hits.push("Stripe live key");
    }
    if contains_pem_private_key(line) {
        hits.push("PEM private key");
    }
    hits
}

fn is_b64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn contains_jwt(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        if &bytes[i..i + 3] == b"eyJ"
            && (i == 0 || !is_b64url_char(bytes[i - 1]))
        {
            let mut j = i + 3;
            while j < bytes.len() && is_b64url_char(bytes[j]) {
                j += 1;
            }
            let part1_len = j - i;
            if part1_len >= 13 && j < bytes.len() && bytes[j] == b'.' {
                let p2_start = j + 1;
                let mut k = p2_start;
                while k < bytes.len() && is_b64url_char(bytes[k]) {
                    k += 1;
                }
                let part2_len = k - p2_start;
                if part2_len >= 8 && k < bytes.len() && bytes[k] == b'.' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_github_token(line: &str) -> bool {
    let bytes = line.as_bytes();
    let prefixes: [&[u8; 4]; 5] = [b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"];
    let mut i = 0usize;
    while i + 24 <= bytes.len() {
        let matched_prefix = prefixes.iter().any(|p| &bytes[i..i + 4] == *p);
        if matched_prefix && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut j = i + 4;
            while j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
                j += 1;
            }
            if j - (i + 4) >= 20 {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_aws_access_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i + 20 <= bytes.len() {
        if &bytes[i..i + 4] == b"AKIA"
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let rest = &bytes[i + 4..i + 20];
            let valid_body = rest
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
            let boundary_after = i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric();
            if valid_body && boundary_after {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_stripe_live_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    let prefix = b"sk_live_";
    let mut i = 0usize;
    while i + prefix.len() + 16 <= bytes.len() {
        if &bytes[i..i + prefix.len()] == prefix
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut j = i + prefix.len();
            while j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
                j += 1;
            }
            if j - (i + prefix.len()) >= 16 {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_pem_private_key(line: &str) -> bool {
    // Construct markers via split literals so xtask itself never embeds a raw PEM header.
    let begin_marker = concat!("-----BEGIN", " ");
    let end_marker = concat!("PRIVATE", " KEY-----");
    let mut search_from = 0usize;
    while let Some(rel_start) = line[search_from..].find(begin_marker) {
        let start = search_from + rel_start + begin_marker.len();
        if let Some(rel_end) = line[start..].find(end_marker) {
            let middle = &line[start..start + rel_end];
            if middle
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b' ')
            {
                return true;
            }
        }
        search_from = start;
    }
    false
}

fn run_schemas(root: &Path) -> Result<(), String> {
    println!("==> [xtask schemas] Building cli-anything and validating schema + SKILL.md");
    let bin = build_cli_binary(root)?;

    let schema_out = Command::new(&bin)
        .args(["-o", "json", "schema"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run '{} schema': {e}", bin.display()))?;

    if !schema_out.status.success() {
        return Err(format!(
            "cli-anything schema exited with {}: {}",
            schema_out.status,
            String::from_utf8_lossy(&schema_out.stderr)
        ));
    }

    let tmp_schema = env::temp_dir().join(format!(
        "cli-anything-schema-check-{}.json",
        std::process::id()
    ));
    fs::write(&tmp_schema, &schema_out.stdout)
        .map_err(|e| format!("failed to write temp schema '{}': {e}", tmp_schema.display()))?;

    let score_status = run_command_checked(
        &bin,
        &[
            "score",
            tmp_schema.to_str().unwrap_or(""),
            "--strict",
        ],
        root,
        "cli-anything score --strict",
    );

    let skill_path = root.join("skills/cli-anything/SKILL.md");
    let skill_status = if score_status.is_ok() {
        run_command_checked(
            &bin,
            &[
                "skill-lint",
                skill_path.to_str().unwrap_or("skills/cli-anything/SKILL.md"),
                "--schema",
                tmp_schema.to_str().unwrap_or(""),
            ],
            root,
            "cli-anything skill-lint",
        )
    } else {
        Ok(())
    };

    let _ = fs::remove_file(&tmp_schema);
    score_status?;
    skill_status?;

    println!("schemas: OK (clispec v0.3 strict score passed + SKILL.md lint passed)");
    Ok(())
}

fn run_sbom(root: &Path) -> Result<(), String> {
    println!("==> [xtask sbom] Generating CycloneDX 1.5 SBOM (zero external deps)");
    let lock_path = root.join("Cargo.lock");
    let packages = if lock_path.is_file() {
        let content = fs::read_to_string(&lock_path)
            .map_err(|e| format!("failed to read '{}': {e}", lock_path.display()))?;
        parse_cargo_lock_packages(&content)
    } else {
        collect_workspace_manifest_packages(root)?
    };

    let sbom = render_cyclonedx_1_5_sbom("cli-anything", env!("CARGO_PKG_VERSION"), &packages);
    let target_dir = target_dir_path(root);
    fs::create_dir_all(&target_dir)
        .map_err(|e| format!("failed to create '{}': {e}", target_dir.display()))?;
    let out_path = target_dir.join("sbom.cdx.json");
    fs::write(&out_path, sbom.as_bytes())
        .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;

    println!(
        "sbom: OK ({} components written to {})",
        packages.len(),
        rel_display(root, &out_path)
    );
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SbomPackage {
    name: String,
    version: String,
    checksum: Option<String>,
}

fn parse_cargo_lock_packages(content: &str) -> Vec<SbomPackage> {
    let mut packages = Vec::new();
    let mut in_pkg = false;
    let mut name = String::new();
    let mut version = String::new();
    let mut checksum: Option<String> = None;

    let flush = |packages: &mut Vec<SbomPackage>,
                 name: &mut String,
                 version: &mut String,
                 checksum: &mut Option<String>| {
        if !name.is_empty() && !version.is_empty() {
            packages.push(SbomPackage {
                name: std::mem::take(name),
                version: std::mem::take(version),
                checksum: checksum.take(),
            });
        } else {
            name.clear();
            version.clear();
            *checksum = None;
        }
    };

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if in_pkg {
                flush(&mut packages, &mut name, &mut version, &mut checksum);
            }
            in_pkg = true;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if line.starts_with('[') {
            flush(&mut packages, &mut name, &mut version, &mut checksum);
            in_pkg = false;
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "name" => name = unquote_toml_string(v),
                "version" => version = unquote_toml_string(v),
                "checksum" => {
                    let s = unquote_toml_string(v);
                    if !s.is_empty() {
                        checksum = Some(s);
                    }
                }
                _ => {}
            }
        }
    }
    if in_pkg {
        flush(&mut packages, &mut name, &mut version, &mut checksum);
    }

    packages.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    packages.dedup();
    packages
}

fn collect_workspace_manifest_packages(root: &Path) -> Result<Vec<SbomPackage>, String> {
    let mut packages = Vec::new();
    for dir_name in ["crates", "apps"] {
        let dir = root.join(dir_name);
        if !dir.is_dir() {
            continue;
        }
        let entries = fs::read_dir(&dir)
            .map_err(|e| format!("failed to read '{}': {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("failed to inspect dir entry: {e}"))?;
            let manifest = entry.path().join("Cargo.toml");
            if manifest.is_file() {
                let content = fs::read_to_string(&manifest)
                    .map_err(|e| format!("failed to read '{}': {e}", manifest.display()))?;
                let parsed = parse_manifest(&content, &manifest)?;
                packages.push(SbomPackage {
                    name: parsed.name,
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    checksum: None,
                });
            }
        }
    }
    packages.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(packages)
}

fn render_cyclonedx_1_5_sbom(root_name: &str, root_version: &str, packages: &[SbomPackage]) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"bomFormat\": \"CycloneDX\",\n");
    out.push_str("  \"specVersion\": \"1.5\",\n");
    out.push_str("  \"version\": 1,\n");
    out.push_str("  \"metadata\": {\n");
    out.push_str("    \"component\": {\n");
    out.push_str("      \"type\": \"application\",\n");
    out.push_str(&format!("      \"name\": {},\n", json_escape(root_name)));
    out.push_str(&format!("      \"version\": {},\n", json_escape(root_version)));
    out.push_str(&format!(
        "      \"purl\": {}\n",
        json_escape(&format!("pkg:cargo/{root_name}@{root_version}"))
    ));
    out.push_str("    }\n");
    out.push_str("  },\n");
    out.push_str("  \"components\": [\n");
    for (idx, pkg) in packages.iter().enumerate() {
        let comma = if idx + 1 == packages.len() { "" } else { "," };
        out.push_str("    {\n");
        out.push_str("      \"type\": \"library\",\n");
        out.push_str(&format!("      \"name\": {},\n", json_escape(&pkg.name)));
        out.push_str(&format!("      \"version\": {},\n", json_escape(&pkg.version)));
        if let Some(sha) = &pkg.checksum {
            out.push_str(&format!(
                "      \"purl\": {},\n",
                json_escape(&format!("pkg:cargo/{}@{}", pkg.name, pkg.version))
            ));
            out.push_str("      \"hashes\": [\n");
            out.push_str(&format!(
                "        {{\"alg\": \"SHA-256\", \"content\": {}}}\n",
                json_escape(sha)
            ));
            out.push_str("      ]\n");
        } else {
            out.push_str(&format!(
                "      \"purl\": {}\n",
                json_escape(&format!("pkg:cargo/{}@{}", pkg.name, pkg.version))
            ));
        }
        out.push_str(&format!("    }}{comma}\n"));
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn run_contracts(root: &Path) -> Result<(), String> {
    let bin = build_cli_binary(root)?;
    run_contracts_with_bin(root, &bin)
}

fn run_contracts_with_bin(root: &Path, bin: &Path) -> Result<(), String> {
    println!("==> [xtask contracts] Verifying bidirectional schema <-> --help CLI contracts");

    let schema_out = Command::new(bin)
        .args(["-o", "json", "schema"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run '{} schema': {e}", bin.display()))?;
    if !schema_out.status.success() {
        return Err(format!(
            "cli-anything schema exited with {}: {}",
            schema_out.status,
            String::from_utf8_lossy(&schema_out.stderr)
        ));
    }

    let schema_text = String::from_utf8(schema_out.stdout)
        .map_err(|e| format!("cli-anything schema output was not valid UTF-8: {e}"))?;
    let declared_commands = extract_schema_command_names(&schema_text)?;
    if declared_commands.is_empty() {
        return Err("cli-anything schema declared zero commands".to_string());
    }

    let mut failures = Vec::new();
    let mut schema_top_level = std::collections::BTreeSet::new();

    for cmd_path in &declared_commands {
        let parts: Vec<&str> = cmd_path.split_whitespace().collect();
        if let Some(first) = parts.first() {
            schema_top_level.insert((*first).to_string());
        }
        let mut help_args = parts;
        help_args.push("--help");
        let out = Command::new(bin)
            .args(&help_args)
            .current_dir(root)
            .output()
            .map_err(|e| format!("failed to run 'cli-anything {}': {e}", help_args.join(" ")))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            failures.push(format!(
                "declared schema command '{cmd_path}' failed `--help` with {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        } else if stdout.trim().is_empty() || !stdout.to_ascii_lowercase().contains("usage:") {
            failures.push(format!(
                "declared schema command '{cmd_path}' emitted empty or non-usage `--help`"
            ));
        }
    }

    let root_help = Command::new(bin)
        .arg("--help")
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run '{} --help': {e}", bin.display()))?;
    if !root_help.status.success() {
        return Err(format!(
            "cli-anything --help exited with {}",
            root_help.status
        ));
    }
    let root_help_text = String::from_utf8_lossy(&root_help.stdout);
    let help_top_level = parse_help_top_level_commands(&root_help_text);
    if help_top_level.is_empty() {
        return Err("could not parse any top-level commands from `cli-anything --help`".to_string());
    }

    for help_cmd in &help_top_level {
        if !schema_top_level.contains(help_cmd) {
            failures.push(format!(
                "undocumented CLI command '{help_cmd}' present in `--help` but missing from `schema`"
            ));
        }
    }
    for schema_cmd in &schema_top_level {
        if !help_top_level.contains(schema_cmd) {
            failures.push(format!(
                "phantom schema command '{schema_cmd}' declared in `schema` but missing from `--help`"
            ));
        }
    }

    if !failures.is_empty() {
        for f in &failures {
            eprintln!("  FAIL: {f}");
        }
        return Err(format!(
            "contract check failed with {} mismatch(es)",
            failures.len()
        ));
    }

    println!(
        "contracts: OK ({} declared command paths verified, {} top-level commands in bidirectional parity)",
        declared_commands.len(),
        help_top_level.len()
    );
    Ok(())
}

/// Pure-`std` JSON extractor for top-level `"commands": [ { "name": "..." }, ... ]`.
fn extract_schema_command_names(json: &str) -> Result<Vec<String>, String> {
    let bytes = json.as_bytes();
    let mut idx = 0usize;
    skip_json_ws(bytes, &mut idx);
    if bytes.get(idx) != Some(&b'{') {
        return Err("schema JSON root is not an object".to_string());
    }
    idx += 1;

    loop {
        skip_json_ws(bytes, &mut idx);
        match bytes.get(idx) {
            Some(&b'}') | None => break,
            Some(&b',') => {
                idx += 1;
                continue;
            }
            Some(&b'"') => {
                let key = parse_json_string(bytes, &mut idx)?;
                skip_json_ws(bytes, &mut idx);
                if bytes.get(idx) != Some(&b':') {
                    return Err("expected ':' after object key in schema JSON".to_string());
                }
                idx += 1;
                skip_json_ws(bytes, &mut idx);
                if key == "commands" {
                    return parse_commands_array_names(bytes, &mut idx);
                }
                skip_json_value(bytes, &mut idx)?;
            }
            Some(other) => {
                return Err(format!(
                    "unexpected byte '{}' while scanning schema JSON root",
                    *other as char
                ));
            }
        }
    }

    Err("schema JSON did not contain a top-level 'commands' array".to_string())
}

fn parse_commands_array_names(bytes: &[u8], idx: &mut usize) -> Result<Vec<String>, String> {
    skip_json_ws(bytes, idx);
    if bytes.get(*idx) != Some(&b'[') {
        return Err("'commands' field in schema JSON is not an array".to_string());
    }
    *idx += 1;
    let mut names = Vec::new();

    loop {
        skip_json_ws(bytes, idx);
        match bytes.get(*idx) {
            Some(&b']') => {
                *idx += 1;
                break;
            }
            Some(&b',') => {
                *idx += 1;
                continue;
            }
            Some(&b'{') => {
                if let Some(name) = parse_command_object_name(bytes, idx)? {
                    names.push(name);
                }
            }
            _ => return Err("unexpected token inside 'commands' array".to_string()),
        }
    }
    Ok(names)
}

fn parse_command_object_name(bytes: &[u8], idx: &mut usize) -> Result<Option<String>, String> {
    if bytes.get(*idx) != Some(&b'{') {
        return Err("expected '{' for command object".to_string());
    }
    *idx += 1;
    let mut found_name = None;

    loop {
        skip_json_ws(bytes, idx);
        match bytes.get(*idx) {
            Some(&b'}') => {
                *idx += 1;
                break;
            }
            Some(&b',') => {
                *idx += 1;
                continue;
            }
            Some(&b'"') => {
                let key = parse_json_string(bytes, idx)?;
                skip_json_ws(bytes, idx);
                if bytes.get(*idx) != Some(&b':') {
                    return Err("expected ':' inside command object".to_string());
                }
                *idx += 1;
                skip_json_ws(bytes, idx);
                if key == "name" {
                    found_name = Some(parse_json_string(bytes, idx)?);
                } else {
                    skip_json_value(bytes, idx)?;
                }
            }
            _ => return Err("unexpected token inside command object".to_string()),
        }
    }
    Ok(found_name)
}

fn skip_json_ws(bytes: &[u8], idx: &mut usize) {
    while let Some(&b) = bytes.get(*idx) {
        if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
            *idx += 1;
        } else {
            break;
        }
    }
}

fn parse_json_string(bytes: &[u8], idx: &mut usize) -> Result<String, String> {
    if bytes.get(*idx) != Some(&b'"') {
        return Err("expected '\"' at start of JSON string".to_string());
    }
    *idx += 1;
    let mut out: Vec<u8> = Vec::new();
    while let Some(&b) = bytes.get(*idx) {
        *idx += 1;
        match b {
            b'"' => {
                return String::from_utf8(out)
                    .map_err(|e| format!("invalid UTF-8 in JSON string: {e}"));
            }
            b'\\' => {
                let Some(&esc) = bytes.get(*idx) else {
                    return Err("unterminated escape sequence in JSON string".to_string());
                };
                *idx += 1;
                match esc {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'u' => {
                        if *idx + 4 > bytes.len() {
                            return Err("truncated \\u escape in JSON string".to_string());
                        }
                        let hex = std::str::from_utf8(&bytes[*idx..*idx + 4])
                            .map_err(|e| format!("invalid UTF-8 in \\u escape: {e}"))?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|e| format!("invalid hex in \\u escape: {e}"))?;
                        if let Some(ch) = char::from_u32(code) {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        *idx += 4;
                    }
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    Err("unterminated JSON string".to_string())
}

fn skip_json_value(bytes: &[u8], idx: &mut usize) -> Result<(), String> {
    skip_json_ws(bytes, idx);
    match bytes.get(*idx) {
        Some(&b'"') => {
            let _ = parse_json_string(bytes, idx)?;
            Ok(())
        }
        Some(&b'{') => {
            *idx += 1;
            loop {
                skip_json_ws(bytes, idx);
                match bytes.get(*idx) {
                    Some(&b'}') => {
                        *idx += 1;
                        return Ok(());
                    }
                    Some(&b',') => {
                        *idx += 1;
                    }
                    Some(&b'"') => {
                        let _ = parse_json_string(bytes, idx)?;
                        skip_json_ws(bytes, idx);
                        if bytes.get(*idx) != Some(&b':') {
                            return Err("expected ':' while skipping JSON object".to_string());
                        }
                        *idx += 1;
                        skip_json_value(bytes, idx)?;
                    }
                    _ => return Err("unexpected token while skipping JSON object".to_string()),
                }
            }
        }
        Some(&b'[') => {
            *idx += 1;
            loop {
                skip_json_ws(bytes, idx);
                match bytes.get(*idx) {
                    Some(&b']') => {
                        *idx += 1;
                        return Ok(());
                    }
                    Some(&b',') => {
                        *idx += 1;
                    }
                    Some(_) => skip_json_value(bytes, idx)?,
                    None => return Err("unterminated JSON array".to_string()),
                }
            }
        }
        Some(_) => {
            while let Some(&b) = bytes.get(*idx) {
                if matches!(b, b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t') {
                    break;
                }
                *idx += 1;
            }
            Ok(())
        }
        None => Err("unexpected EOF while skipping JSON value".to_string()),
    }
}

fn parse_help_top_level_commands(help: &str) -> std::collections::BTreeSet<String> {
    let mut cmds = std::collections::BTreeSet::new();
    let mut in_commands = false;

    for raw_line in help.lines() {
        let trimmed = raw_line.trim();
        if !in_commands {
            if trimmed == "Commands:" || trimmed == "SUBCOMMANDS:" {
                in_commands = true;
            }
            continue;
        }
        if trimmed.is_empty() {
            break;
        }
        // Top-level command lines in clap --help are indented by exactly 2 spaces.
        if !raw_line.starts_with("  ") || raw_line.starts_with("   ") {
            if !raw_line.starts_with(' ') {
                break;
            }
            continue;
        }
        if let Some(first) = trimmed.split_whitespace().next()
            && first != "help"
        {
            cmds.insert(first.to_string());
        }
    }
    cmds
}

fn run_env_surface(root: &Path) -> Result<(), String> {
    println!("==> [xtask env-surface] Auditing crates/ and apps/ for undocumented env::var reads");
    let mut rs_files = Vec::new();
    for dir_name in ["crates", "apps"] {
        let dir = root.join(dir_name);
        if dir.is_dir() {
            collect_rs_files_excluding_tests(root, &dir, &mut rs_files)?;
        }
    }
    rs_files.sort();

    let mut violations = Vec::new();
    let mut total_reads = 0usize;

    for rel in &rs_files {
        let abs = root.join(rel);
        let content = fs::read_to_string(&abs)
            .map_err(|e| format!("failed to read '{}': {e}", abs.display()))?;
        let reads = extract_prod_env_var_literals(&content);
        total_reads += reads.len();
        for (line_no, var_name) in reads {
            if !ENV_SURFACE_ALLOWLIST.contains(&var_name.as_str()) {
                violations.push(format!(
                    "{}:{line_no}: undocumented env var '{var_name}' (add to ENV_SURFACE_ALLOWLIST if intentional)",
                    rel.to_string_lossy().replace('\\', "/")
                ));
            }
        }
    }

    if !violations.is_empty() {
        for v in &violations {
            eprintln!("  FAIL: {v}");
        }
        return Err(format!(
            "env-surface audit failed with {} undocumented env var read(s)",
            violations.len()
        ));
    }

    println!(
        "env-surface: OK ({} .rs files scanned, {} literal env reads verified against canonical allowlist)",
        rs_files.len(),
        total_reads
    );
    Ok(())
}

fn collect_rs_files_excluding_tests(
    root: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to inspect dir entry: {e}"))?;
        let path = entry.path();
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if SKIP_DIRS.contains(&name_str.as_ref()) || name_str == "tests" {
                continue;
            }
            collect_rs_files_excluding_tests(root, &path, out)?;
        } else if file_type.is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

#[derive(Default)]
struct BraceScanState {
    block_comment_depth: usize,
    raw_string_hashes: Option<usize>,
}

/// Counts `{` and `}` in Rust code on `line`, ignoring string literals, char literals,
/// and `//` or `/* ... */` comments.
fn count_code_braces(line: &str, state: &mut BraceScanState) -> (isize, isize) {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut opens = 0isize;
    let mut closes = 0isize;
    let mut in_string = false;

    while i < len {
        if let Some(hashes) = state.raw_string_hashes {
            if bytes[i] == b'"' {
                let mut h = 0usize;
                while h < hashes && i + 1 + h < len && bytes[i + 1 + h] == b'#' {
                    h += 1;
                }
                if h == hashes {
                    state.raw_string_hashes = None;
                    i += 1 + hashes;
                    continue;
                }
            }
            i += 1;
            continue;
        }

        if state.block_comment_depth > 0 {
            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                state.block_comment_depth += 1;
                i += 2;
            } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                state.block_comment_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if in_string {
            if bytes[i] == b'\\' {
                i += 2;
            } else if bytes[i] == b'"' {
                in_string = false;
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }

        // Line comment
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        // Block comment start
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            state.block_comment_depth += 1;
            i += 2;
            continue;
        }
        // Raw string start: r"...", r#"..."#, br"...", br#"..."#
        if (bytes[i] == b'r' || (bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'r'))
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let r_pos = if bytes[i] == b'b' { i + 1 } else { i };
            let mut j = r_pos + 1;
            while j < len && bytes[j] == b'#' {
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                state.raw_string_hashes = Some(j - (r_pos + 1));
                i = j + 1;
                continue;
            }
        }
        // Normal string literal
        if bytes[i] == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        // Char literal (e.g. '{', '}', '\'') without misreading lifetimes ('a)
        if bytes[i] == b'\'' {
            if i + 2 < len && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
            if i + 3 < len && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                i += 4;
                continue;
            }
        }

        match bytes[i] {
            b'{' => opens += 1,
            b'}' => closes += 1,
            _ => {}
        }
        i += 1;
    }

    (opens, closes)
}

/// Scans Rust source for `env::var("...")` / `env::var_os("...")` string-literal reads
/// outside `#[cfg(test)]` blocks.
fn extract_prod_env_var_literals(src: &str) -> Vec<(usize, String)> {
    let mut results = Vec::new();
    let mut pending_cfg_test = false;
    let mut in_test_block = false;
    let mut test_brace_depth = 0isize;
    let mut brace_state = BraceScanState::default();

    for (idx, line) in src.lines().enumerate() {
        let trimmed = line.trim();
        if !in_test_block && brace_state.block_comment_depth == 0 && brace_state.raw_string_hashes.is_none()
            && trimmed.starts_with("#[cfg(test)]")
        {
            pending_cfg_test = true;
            continue;
        }

        if pending_cfg_test {
            let (opens, closes) = count_code_braces(line, &mut brace_state);
            if opens > 0 {
                pending_cfg_test = false;
                test_brace_depth = opens - closes;
                if test_brace_depth > 0 {
                    in_test_block = true;
                }
            } else if trimmed.ends_with(';') {
                // Single-item `#[cfg(test)] mod tests;`
                pending_cfg_test = false;
            }
            continue;
        }

        if in_test_block {
            let (opens, closes) = count_code_braces(line, &mut brace_state);
            test_brace_depth += opens - closes;
            if test_brace_depth <= 0 {
                in_test_block = false;
                test_brace_depth = 0;
            }
            continue;
        }

        // Keep comment/raw-string state in sync on non-test lines too
        let _ = count_code_braces(line, &mut brace_state);

        for pattern in ["env::var(", "env::var_os("] {
            let mut search_from = 0usize;
            while let Some(pos) = line[search_from..].find(pattern) {
                let after = search_from + pos + pattern.len();
                let rest = line[after..].trim_start();
                if let Some(quoted) = rest.strip_prefix('"')
                    && let Some(end_quote) = quoted.find('"')
                {
                    let var_name = &quoted[..end_quote];
                    if !var_name.is_empty() {
                        results.push((idx + 1, var_name.to_string()));
                    }
                }
                search_from = after;
            }
        }
    }

    results
}

fn run_repro_check(root: &Path) -> Result<(), String> {
    let bin = build_cli_binary(root)?;
    run_repro_check_with_bin(root, &bin)
}

fn run_repro_check_with_bin(root: &Path, bin: &Path) -> Result<(), String> {
    println!("==> [xtask repro-check] Running two-tree deterministic reproducibility check");
    let pid = std::process::id();
    let tree_a = env::temp_dir().join(format!("cli-anything-repro-a-{pid}"));
    let tree_b = env::temp_dir().join(format!("cli-anything-repro-b-{pid}"));
    let _ = fs::remove_dir_all(&tree_a);
    let _ = fs::remove_dir_all(&tree_b);

    let result = (|| -> Result<usize, String> {
        for tree in [&tree_a, &tree_b] {
            let tree_str = tree.to_string_lossy().into_owned();
            run_command_checked(
                bin,
                &[
                    "synthesize",
                    "fixtures/sample-todo.har",
                    "--name",
                    "repro-cli",
                    "--out",
                    &tree_str,
                ],
                root,
                "repro synthesize",
            )?;
            run_command_checked(bin, &["generate", &tree_str], root, "repro generate")?;
            run_command_checked(bin, &["dist", &tree_str], root, "repro dist")?;
        }

        let mut files_a = Vec::new();
        let mut files_b = Vec::new();
        collect_files(&tree_a, &tree_a, &mut files_a)?;
        collect_files(&tree_b, &tree_b, &mut files_b)?;
        files_a.sort();
        files_b.sort();

        if files_a != files_b {
            return Err(format!(
                "reproducibility failure: generated file sets differ ({} files in tree A vs {} files in tree B)",
                files_a.len(),
                files_b.len()
            ));
        }

        let mut mismatches = Vec::new();
        for rel in &files_a {
            let bytes_a = fs::read(tree_a.join(rel))
                .map_err(|e| format!("failed to read tree A '{}': {e}", rel.display()))?;
            let bytes_b = fs::read(tree_b.join(rel))
                .map_err(|e| format!("failed to read tree B '{}': {e}", rel.display()))?;
            let hash_a = sha256_hex(&bytes_a);
            let hash_b = sha256_hex(&bytes_b);
            if hash_a != hash_b || bytes_a != bytes_b {
                mismatches.push(format!(
                    "{}: tree A sha256={hash_a} ({} bytes) != tree B sha256={hash_b} ({} bytes)",
                    rel.to_string_lossy().replace('\\', "/"),
                    bytes_a.len(),
                    bytes_b.len()
                ));
            }
        }

        if !mismatches.is_empty() {
            for m in &mismatches {
                eprintln!("  FAIL: {m}");
            }
            return Err(format!(
                "repro-check failed: {} non-deterministic file(s)",
                mismatches.len()
            ));
        }

        Ok(files_a.len())
    })();

    let _ = fs::remove_dir_all(&tree_a);
    let _ = fs::remove_dir_all(&tree_b);

    let count = result?;
    println!(
        "repro-check: OK ({count} files identical byte-for-byte with matching SHA-256 across two clean trees)"
    );
    Ok(())
}

/// Pure-`std` FIPS 180-4 SHA-256 hex digest (zero external dependencies).
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}

fn run_deps(root: &Path) -> Result<(), String> {
    println!(
        "==> [xtask deps] Verifying SHA-pinned GitHub Actions, SPDX licenses, and workspace dep hygiene"
    );
    let mut violations = Vec::new();

    // 1. Verify every GitHub Action `uses:` in `.github/workflows/*.yml` is pinned to a 40-char hex SHA.
    let workflows_dir = root.join(".github/workflows");
    if !workflows_dir.is_dir() {
        violations.push("missing .github/workflows directory".to_string());
    } else {
        let mut workflow_files = Vec::new();
        let entries = fs::read_dir(&workflows_dir)
            .map_err(|e| format!("failed to read '{}': {e}", workflows_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("failed to inspect workflow entry: {e}"))?;
            let path = entry.path();
            if path.is_file()
                && matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("yml" | "yaml")
                )
            {
                workflow_files.push(path);
            }
        }
        workflow_files.sort();
        if workflow_files.is_empty() {
            violations.push("no workflow files found under .github/workflows/".to_string());
        }
        for wf in &workflow_files {
            let content = fs::read_to_string(wf)
                .map_err(|e| format!("failed to read '{}': {e}", wf.display()))?;
            let rel = rel_display(root, wf);
            violations.extend(check_workflow_action_pins(&content, &rel));
        }
    }

    // 2. Verify root Cargo.toml & member manifests declare allowlisted SPDX licenses
    //    and every `[workspace.dependencies]` key is referenced by at least one member.
    let root_manifest_path = root.join("Cargo.toml");
    let root_content = fs::read_to_string(&root_manifest_path)
        .map_err(|e| format!("failed to read '{}': {e}", root_manifest_path.display()))?;
    let root_info = parse_workspace_root_manifest(&root_content);

    let workspace_license_valid = match &root_info.workspace_license {
        Some(lic) if LICENSE_ALLOWLIST.contains(&lic.as_str()) => true,
        Some(lic) => {
            violations.push(format!(
                "Cargo.toml: [workspace.package].license '{lic}' is not in LICENSE_ALLOWLIST"
            ));
            false
        }
        None => false,
    };

    let member_manifests = collect_member_manifests(root)?;
    if member_manifests.is_empty() {
        violations.push("no workspace member Cargo.toml manifests found".to_string());
    }

    let mut all_referenced_deps = std::collections::BTreeSet::new();
    for manifest in &member_manifests {
        let content = fs::read_to_string(manifest)
            .map_err(|e| format!("failed to read '{}': {e}", manifest.display()))?;
        let rel = rel_display(root, manifest);
        let member_info = parse_member_manifest_governance(&content);

        match member_info.license {
            MemberLicense::Workspace => {
                if !workspace_license_valid {
                    violations.push(format!(
                        "{rel}: inherits license.workspace = true, but root [workspace.package].license is missing or not allowlisted"
                    ));
                }
            }
            MemberLicense::Explicit(lic) => {
                if !LICENSE_ALLOWLIST.contains(&lic.as_str()) {
                    violations.push(format!(
                        "{rel}: license '{lic}' is not in LICENSE_ALLOWLIST"
                    ));
                }
            }
            MemberLicense::Missing => {
                violations.push(format!("{rel}: missing [package].license declaration"));
            }
        }

        all_referenced_deps.extend(member_info.referenced_deps);
    }

    for ws_dep in &root_info.workspace_deps {
        if !all_referenced_deps.contains(ws_dep) {
            violations.push(format!(
                "Cargo.toml: unreferenced [workspace.dependencies] entry '{ws_dep}' (not used by any member manifest)"
            ));
        }
    }

    if !violations.is_empty() {
        for v in &violations {
            eprintln!("  FAIL: {v}");
        }
        return Err(format!(
            "deps governance check failed with {} violation(s)",
            violations.len()
        ));
    }

    println!(
        "deps: OK (all workflow actions 40-char SHA-pinned, {} member manifests allowlisted SPDX, {} workspace deps referenced)",
        member_manifests.len(),
        root_info.workspace_deps.len()
    );
    Ok(())
}

fn check_workflow_action_pins(content: &str, rel_path: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let uncommented = strip_toml_comment(raw_line).trim();
        let candidate = if let Some(rest) = uncommented.strip_prefix('-') {
            if rest.starts_with(char::is_whitespace) {
                rest.trim_start()
            } else {
                uncommented
            }
        } else {
            uncommented
        };

        let Some(raw_target) = candidate.strip_prefix("uses:") else {
            continue;
        };
        let target = unquote_toml_string(raw_target.trim());
        if target.is_empty() || target.starts_with("./") || target.starts_with("docker://") {
            continue;
        }

        match target.rsplit_once('@') {
            Some((_action, reference))
                if reference.len() == 40
                    && reference.bytes().all(|b| b.is_ascii_hexdigit()) => {}
            _ => {
                violations.push(format!(
                    "{rel_path}:{}: GitHub Action '{target}' is not pinned to a full 40-char hex commit SHA",
                    idx + 1
                ));
            }
        }
    }
    violations
}

#[derive(Debug, Default)]
struct WorkspaceRootInfo {
    workspace_license: Option<String>,
    workspace_deps: Vec<String>,
}

fn parse_workspace_root_manifest(content: &str) -> WorkspaceRootInfo {
    let mut info = WorkspaceRootInfo::default();
    let mut section = String::new();

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            if let Some(sub) = section.strip_prefix("workspace.dependencies.") {
                let dep_key = unquote_toml_string(sub.trim());
                if !dep_key.is_empty() && !info.workspace_deps.contains(&dep_key) {
                    info.workspace_deps.push(dep_key);
                }
            }
            continue;
        }

        if section == "workspace.package" {
            if let Some((k, v)) = line.split_once('=')
                && k.trim() == "license"
            {
                let lic = unquote_toml_string(v.trim());
                if !lic.is_empty() {
                    info.workspace_license = Some(lic);
                }
            }
        } else if section == "workspace.dependencies"
            && let Some((raw_key, _)) = line.split_once('=')
        {
            let dep_key = normalize_dep_key(raw_key.trim());
            if !dep_key.is_empty() && !info.workspace_deps.contains(&dep_key) {
                info.workspace_deps.push(dep_key);
            }
        }
    }

    info
}

#[derive(Debug, PartialEq, Eq)]
enum MemberLicense {
    Workspace,
    Explicit(String),
    Missing,
}

#[derive(Debug)]
struct MemberGovernanceInfo {
    license: MemberLicense,
    referenced_deps: std::collections::BTreeSet<String>,
}

fn parse_member_manifest_governance(content: &str) -> MemberGovernanceInfo {
    let mut license = MemberLicense::Missing;
    let mut referenced_deps = std::collections::BTreeSet::new();
    let mut section = String::new();

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            if let Some(sub) = section
                .strip_prefix("dependencies.")
                .or_else(|| section.strip_prefix("dev-dependencies."))
                .or_else(|| section.strip_prefix("build-dependencies."))
            {
                let dep_key = unquote_toml_string(sub.trim());
                if !dep_key.is_empty() {
                    referenced_deps.insert(dep_key);
                }
            }
            continue;
        }

        if section == "package" {
            if let Some((raw_k, raw_v)) = line.split_once('=') {
                let k = raw_k.trim();
                let v = raw_v.trim();
                if k == "license.workspace" && v == "true" {
                    license = MemberLicense::Workspace;
                } else if k == "license" {
                    if v.starts_with('{') && v.contains("workspace") && v.contains("true") {
                        license = MemberLicense::Workspace;
                    } else {
                        let lic = unquote_toml_string(v);
                        if !lic.is_empty() {
                            license = MemberLicense::Explicit(lic);
                        }
                    }
                }
            }
        } else if section == "dependencies"
            || section == "dev-dependencies"
            || section == "build-dependencies"
            || section.ends_with(".dependencies")
            || section.ends_with(".dev-dependencies")
            || section.ends_with(".build-dependencies")
        {
            if let Some((raw_key, raw_val)) = line.split_once('=') {
                let dep_key = normalize_dep_key(raw_key.trim());
                if !dep_key.is_empty() {
                    referenced_deps.insert(dep_key);
                }
                if let Some(actual_pkg) = extract_inline_package_override(raw_val) {
                    referenced_deps.insert(actual_pkg);
                }
            }
        } else if (section.starts_with("dependencies.")
            || section.starts_with("dev-dependencies.")
            || section.starts_with("build-dependencies."))
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "package"
        {
            let actual = unquote_toml_string(v.trim());
            if !actual.is_empty() {
                referenced_deps.insert(actual);
            }
        }
    }

    MemberGovernanceInfo {
        license,
        referenced_deps,
    }
}

fn collect_member_manifests(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut manifests = Vec::new();
    for dir_name in ["crates", "apps"] {
        let dir = root.join(dir_name);
        if !dir.is_dir() {
            continue;
        }
        let entries = fs::read_dir(&dir)
            .map_err(|e| format!("failed to read '{}': {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("failed to inspect dir entry: {e}"))?;
            let manifest = entry.path().join("Cargo.toml");
            if manifest.is_file() {
                manifests.push(manifest);
            }
        }
    }
    let xtask_manifest = root.join("xtask/Cargo.toml");
    if xtask_manifest.is_file() {
        manifests.push(xtask_manifest);
    }
    manifests.sort();
    Ok(manifests)
}

fn run_docs_check(root: &Path) -> Result<(), String> {
    println!(
        "==> [xtask docs-check] Verifying CLAUDE.md symlink, threat-model pointers, CLI/env docs, and CHANGELOG.md"
    );
    let mut violations = Vec::new();

    // 1. Verify CLAUDE.md is a symlink pointing to AGENTS.md.
    let claude_path = root.join("CLAUDE.md");
    match fs::symlink_metadata(&claude_path) {
        Ok(meta) if meta.file_type().is_symlink() => match fs::read_link(&claude_path) {
            Ok(target) if target == Path::new("AGENTS.md") => {}
            Ok(other) => violations.push(format!(
                "CLAUDE.md symlink points to '{}' instead of 'AGENTS.md'",
                other.display()
            )),
            Err(e) => violations.push(format!("failed to read CLAUDE.md symlink target: {e}")),
        },
        Ok(_) => violations.push("CLAUDE.md exists but is not a symlink to AGENTS.md".to_string()),
        Err(_) => violations.push("CLAUDE.md symlink is missing".to_string()),
    }

    // 2. Verify required governance documents exist.
    let required_files = [
        "docs/THREAT_MODEL.md",
        "docs/CLI.md",
        ".env.example",
        "CHANGELOG.md",
        ".github/dependabot.yml",
    ];
    for rel in required_files {
        if !root.join(rel).is_file() {
            violations.push(format!("required governance file '{rel}' is missing"));
        }
    }

    // 3. Verify every backticked repo file path in docs/THREAT_MODEL.md exists on disk.
    let mut verified_pointers = 0usize;
    let threat_model_path = root.join("docs/THREAT_MODEL.md");
    if threat_model_path.is_file() {
        let tm_content = fs::read_to_string(&threat_model_path)
            .map_err(|e| format!("failed to read '{}': {e}", threat_model_path.display()))?;
        match validate_threat_model_pointers(root, &tm_content) {
            Ok(count) => verified_pointers = count,
            Err(errs) => violations.extend(errs),
        }
    }

    // 4. Verify every CLI_ANYTHING_*, NO_*, REDUCED_MOTION, and CLICOLOR* var in
    //    ENV_SURFACE_ALLOWLIST appears in both docs/CLI.md and .env.example.
    let cli_md_path = root.join("docs/CLI.md");
    let env_example_path = root.join(".env.example");
    if cli_md_path.is_file() && env_example_path.is_file() {
        let cli_md = fs::read_to_string(&cli_md_path)
            .map_err(|e| format!("failed to read '{}': {e}", cli_md_path.display()))?;
        let env_example = fs::read_to_string(&env_example_path)
            .map_err(|e| format!("failed to read '{}': {e}", env_example_path.display()))?;

        for &var in ENV_SURFACE_ALLOWLIST {
            if !is_cli_contract_env_var(var) {
                continue;
            }
            if !contains_identifier(&cli_md, var) {
                violations.push(format!(
                    "docs/CLI.md is missing allowlisted environment variable '{var}'"
                ));
            }
            if !contains_identifier(&env_example, var) {
                violations.push(format!(
                    ".env.example is missing allowlisted environment variable '{var}'"
                ));
            }
        }
    }

    // 5. Verify CHANGELOG.md has `## [Unreleased]` and no `### Removed` under `Unreleased`.
    let changelog_path = root.join("CHANGELOG.md");
    if changelog_path.is_file() {
        let changelog = fs::read_to_string(&changelog_path)
            .map_err(|e| format!("failed to read '{}': {e}", changelog_path.display()))?;
        if let Err(errs) = validate_changelog(&changelog) {
            violations.extend(errs);
        }
    }

    if !violations.is_empty() {
        for v in &violations {
            eprintln!("  FAIL: {v}");
        }
        return Err(format!(
            "docs-check failed with {} violation(s)",
            violations.len()
        ));
    }

    println!(
        "docs-check: OK (CLAUDE.md -> AGENTS.md, {verified_pointers} THREAT_MODEL.md pointers verified, CLI/env parity and CHANGELOG.md valid)"
    );
    Ok(())
}

fn is_cli_contract_env_var(var: &str) -> bool {
    var.starts_with("CLI_ANYTHING_")
        || var.starts_with("NO_")
        || var == "REDUCED_MOTION"
        || var.starts_with("CLICOLOR")
}

fn contains_identifier(haystack: &str, ident: &str) -> bool {
    let h = haystack.as_bytes();
    let needle = ident.as_bytes();
    if needle.is_empty() || needle.len() > h.len() {
        return false;
    }
    let is_ident_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(ident) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_ident_byte(h[abs - 1]);
        let after_idx = abs + needle.len();
        let after_ok = after_idx == h.len() || !is_ident_byte(h[after_idx]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn extract_backticked_repo_paths(markdown: &str) -> Vec<String> {
    const PREFIXES: &[&str] = &["crates/", "apps/", "xtask/", "docs/", "skills/"];
    let mut paths = Vec::new();
    let mut in_fence = false;

    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && bytes[j] != b'`' {
                    j += 1;
                }
                if j < bytes.len() {
                    let span = line[start..j].trim();
                    if !span.contains(char::is_whitespace)
                        && PREFIXES.iter().any(|p| span.starts_with(p))
                    {
                        let clean = span.split('#').next().unwrap_or(span);
                        if !clean.is_empty() {
                            paths.push(clean.to_string());
                        }
                    }
                    i = j + 1;
                    continue;
                }
            }
            i += 1;
        }
    }

    paths
}

fn validate_threat_model_pointers(root: &Path, markdown: &str) -> Result<usize, Vec<String>> {
    let paths = extract_backticked_repo_paths(markdown);
    if paths.is_empty() {
        return Err(vec![
            "docs/THREAT_MODEL.md contains no backticked repo file pointers".to_string(),
        ]);
    }
    let mut violations = Vec::new();
    for rel in &paths {
        if !root.join(rel).exists() {
            violations.push(format!(
                "docs/THREAT_MODEL.md references missing repo path '{rel}'"
            ));
        }
    }
    if violations.is_empty() {
        Ok(paths.len())
    } else {
        Err(violations)
    }
}

fn validate_changelog(content: &str) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    let mut found_unreleased = false;
    let mut in_unreleased = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed == "## [Unreleased]" {
            found_unreleased = true;
            in_unreleased = true;
            continue;
        }
        if in_unreleased {
            if trimmed.starts_with("## ") {
                in_unreleased = false;
                continue;
            }
            if trimmed == "### Removed" || trimmed.starts_with("### Removed ") {
                violations.push(format!(
                    "CHANGELOG.md:{}: '### Removed' is forbidden under '## [Unreleased]'",
                    idx + 1
                ));
            }
        }
    }

    if !found_unreleased {
        violations.push("CHANGELOG.md is missing a '## [Unreleased]' section".to_string());
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

fn run_ci(root: &Path) -> Result<(), String> {
    println!("==> [xtask ci] Running full workspace verification pipeline");
    run_layers(root)?;
    run_secrets(root)?;
    run_env_surface(root)?;
    run_deps(root)?;
    run_docs_check(root)?;

    let cargo = cargo_bin();
    println!("==> [xtask ci] Running cargo clippy --workspace --all-targets -- -D warnings");
    run_command_checked(
        &cargo,
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        root,
        "cargo clippy",
    )?;

    println!("==> [xtask ci] Running cargo test --workspace");
    run_command_checked(&cargo, &["test", "--workspace"], root, "cargo test")?;

    println!(
        "==> [xtask ci] Running cargo clippy -p cli-anything-engine --features wasm-plugins --all-targets -- -D warnings"
    );
    run_command_checked(
        &cargo,
        &[
            "clippy",
            "-p",
            "cli-anything-engine",
            "--features",
            "wasm-plugins",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        root,
        "cargo clippy (wasm-plugins)",
    )?;

    println!("==> [xtask ci] Running cargo test -p cli-anything-engine --features wasm-plugins");
    run_command_checked(
        &cargo,
        &["test", "-p", "cli-anything-engine", "--features", "wasm-plugins"],
        root,
        "cargo test (wasm-plugins)",
    )?;

    run_schemas(root)?;

    let bin = cli_binary_path(root);
    run_contracts_with_bin(root, &bin)?;
    run_repro_check_with_bin(root, &bin)?;

    println!("==> [xtask ci] Running cli-anything selftest");
    run_command_checked(&bin, &["selftest"], root, "cli-anything selftest")?;

    println!("==> [xtask ci] Running cli-anything score --binary");
    let bin_str = bin.to_string_lossy().into_owned();
    run_command_checked(
        &bin,
        &["score", "--binary", &bin_str, "--strict"],
        root,
        "cli-anything score --binary",
    )?;

    println!("ci: ALL CHECKS PASSED");
    Ok(())
}

fn cargo_bin() -> PathBuf {
    env::var_os("CARGO").map_or_else(|| PathBuf::from("cargo"), PathBuf::from)
}

fn target_dir_path(root: &Path) -> PathBuf {
    env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from)
}

fn cli_binary_path(root: &Path) -> PathBuf {
    let target_dir = target_dir_path(root);
    let exe_name = if cfg!(windows) {
        "cli-anything.exe"
    } else {
        "cli-anything"
    };
    target_dir.join("debug").join(exe_name)
}

fn build_cli_binary(root: &Path) -> Result<PathBuf, String> {
    let cargo = cargo_bin();
    run_command_checked(
        &cargo,
        &["build", "-p", "cli-anything"],
        root,
        "cargo build -p cli-anything",
    )?;
    let bin = cli_binary_path(root);
    if !bin.is_file() {
        return Err(format!(
            "expected built binary at '{}' but it was not found",
            bin.display()
        ));
    }
    Ok(bin)
}

fn run_command_checked(
    program: &Path,
    args: &[&str],
    cwd: &Path,
    label: &str,
) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .status()
        .map_err(|e| format!("failed to launch {label} ({}): {e}", program.display()))?;
    if !status.success() {
        return Err(format!("{label} failed with exit status {status}"));
    }
    Ok(())
}

fn rel_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn layer_table_strictly_orders_workspace_crates() {
        let map: BTreeMap<&str, u8> = LAYER_TABLE.iter().map(|s| (s.name, s.rank)).collect();
        assert_eq!(map["cli-anything-evidence"], 0);
        assert_eq!(map["cli-anything-ir"], 1);
        assert_eq!(map["cli-anything-wire"], 2);
        assert_eq!(map["cli-anything-inspect"], 3);
        assert_eq!(map["cli-anything-codegen"], 4);
        assert_eq!(map["cli-anything-engine"], 5);
        assert_eq!(map["cli-anything-mcp"], 6);
        assert_eq!(map["cli-anything"], 7);
        assert_eq!(layer_spec("cli-anything-codegen").unwrap().max_dep_rank, Some(1));
    }

    #[test]
    fn manifest_parser_extracts_package_and_deps() {
        let toml = r#"
[package]
name = "cli-anything-engine"
version.workspace = true

[dependencies]
cli-anything-evidence.workspace = true
cli-anything-ir = { path = "../cli-anything-ir" }
aliased = { package = "cli-anything-wire", path = "../cli-anything-wire" }
serde.workspace = true # trailing comment

[dev-dependencies]
cli-anything = { path = "../../apps/cli-anything" }
"#;
        let parsed = parse_manifest(toml, Path::new("Cargo.toml")).unwrap();
        assert_eq!(parsed.name, "cli-anything-engine");
        assert!(parsed.dependencies.contains(&"cli-anything-evidence".to_string()));
        assert!(parsed.dependencies.contains(&"cli-anything-ir".to_string()));
        assert!(parsed.dependencies.contains(&"cli-anything-wire".to_string()));
        assert!(!parsed.dependencies.contains(&"cli-anything".to_string()));
    }

    #[test]
    fn secret_scanner_catches_all_five_families_and_ignores_regex_patterns() {
        let jwt = concat!("eyJhbGciOiJIUzI1NiJ9", ".payload123456", ".sig789");
        let gh = concat!("ghp_", "0123456789abcdefghij1234");
        let aws = concat!("AKIA", "0123456789ABCDEF");
        let stripe = concat!("sk_live_", "0123456789abcdef1234");
        let pem = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");

        assert!(contains_jwt(jwt));
        assert!(contains_github_token(gh));
        assert!(contains_aws_access_key(aws));
        assert!(contains_stripe_live_key(stripe));
        assert!(contains_pem_private_key(pem));

        // Must NOT false-positive on the regex pattern in redact.rs
        let regex_line = r#"("private_key_pem", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),"#;
        assert!(scan_line_for_secrets(regex_line).is_empty());
        assert!(scan_line_for_secrets("Authorization: Bearer <REDACTED:BEARER:1>").is_empty());
    }

    #[test]
    fn cyclonedx_sbom_parser_and_renderer_emit_valid_structure() {
        let lock = r#"
[[package]]
name = "serde"
version = "1.0.200"
checksum = "abc123"

[[package]]
name = "cli-anything-ir"
version = "0.1.0"
"#;
        let pkgs = parse_cargo_lock_packages(lock);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "cli-anything-ir");
        assert_eq!(pkgs[1].name, "serde");
        assert_eq!(pkgs[1].checksum.as_deref(), Some("abc123"));

        let json = render_cyclonedx_1_5_sbom("cli-anything", "0.1.0", &pkgs);
        assert!(json.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(json.contains("\"specVersion\": \"1.5\""));
        assert!(json.contains("\"purl\": \"pkg:cargo/serde@1.0.200\""));
        assert!(json.contains("\"alg\": \"SHA-256\""));
    }

    #[test]
    fn schema_extractor_ignores_nested_arg_names() {
        let json = r#"{
  "clispec": "0.3",
  "name": "cli-anything",
  "commands": [
    {
      "name": "capture cdp",
      "args": [{"name": "cdp_jsonl", "type": "string"}],
      "output_fields": [{"name": "cli_name", "type": "string"}]
    },
    {
      "name": "registry build",
      "args": [{"name": "--out", "type": "string"}]
    }
  ]
}"#;
        let names = extract_schema_command_names(json).unwrap();
        assert_eq!(names, vec!["capture cdp", "registry build"]);
    }

    #[test]
    fn help_parser_extracts_top_level_commands_excluding_help() {
        let help = "\
Usage: cli-anything [OPTIONS] <COMMAND>

Commands:
  schema       Output schema
  capture      Capture traffic
  registry     Manage registry
  help         Print this message or the help of the given subcommand(s)

Options:
  -h, --help   Print help
";
        let cmds: Vec<String> = parse_help_top_level_commands(help).into_iter().collect();
        assert_eq!(cmds, vec!["capture", "registry", "schema"]);
    }

    #[test]
    fn env_surface_scanner_audits_prod_and_skips_cfg_test() {
        let src = r#"
fn prod() {
    let _ = std::env::var("HOME");
    let _ = std::env::var_os("SECRET_UNDOCUMENTED_VAR");
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_only() {
        let _ = std::env::var("TEST_ONLY_VAR");
    }
}
"#;
        let reads = extract_prod_env_var_literals(src);
        assert_eq!(
            reads,
            vec![
                (3, "HOME".to_string()),
                (4, "SECRET_UNDOCUMENTED_VAR".to_string())
            ]
        );
    }

    #[test]
    fn pure_std_sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn workflow_action_sha_pinning_validator_enforces_40_hex_sha() {
        let good = r#"
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  - uses: ./local-action
  - uses: docker://alpine:3.20
"#;
        assert!(check_workflow_action_pins(good, ".github/workflows/ci.yml").is_empty());

        let bad = r#"
steps:
  - uses: actions/checkout@v4
  - uses: dtolnay/rust-toolchain@main
  - uses: Swatinem/rust-cache@d1527c8f67ef
"#;
        let errs = check_workflow_action_pins(bad, ".github/workflows/bad.yml");
        assert_eq!(errs.len(), 3);
        assert!(errs[0].contains("actions/checkout@v4"));
        assert!(errs[1].contains("dtolnay/rust-toolchain@main"));
        assert!(errs[2].contains("Swatinem/rust-cache@d1527c8f67ef"));
    }

    #[test]
    fn changelog_validator_requires_unreleased_and_forbids_removed() {
        let valid = r#"
# Changelog

## [Unreleased]

### Added
- New feature.

### Security
- Hardened parser.

## [0.1.0] - 2026-12-13

### Removed
- Legacy prototype.
"#;
        assert!(validate_changelog(valid).is_ok());

        let missing_unreleased = "# Changelog\n\n## [0.1.0] - 2026-12-13\n";
        let errs = validate_changelog(missing_unreleased).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("missing")));

        let has_removed = r#"
## [Unreleased]

### Added
- Something.

### Removed
- Breaking removal.
"#;
        let errs = validate_changelog(has_removed).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("### Removed")));
    }

    #[test]
    fn threat_model_pointer_checker_validates_repo_paths() {
        let md = r#"
# Threat Model
- Redaction: `crates/cli-anything-wire/src/redact.rs`
- Governance: `xtask/src/main.rs`
- Ignore code fence:
```
`crates/does-not-exist/src/fake.rs`
```
"#;
        let extracted = extract_backticked_repo_paths(md);
        assert_eq!(
            extracted,
            vec![
                "crates/cli-anything-wire/src/redact.rs".to_string(),
                "xtask/src/main.rs".to_string(),
            ]
        );

        let root = repo_root();
        assert_eq!(validate_threat_model_pointers(&root, md).unwrap(), 2);

        let broken = "Missing file: `crates/cli-anything-wire/src/does_not_exist.rs`";
        let errs = validate_threat_model_pointers(&root, broken).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("does_not_exist.rs"));
    }

    #[test]
    fn workspace_manifest_governance_checks_licenses_and_refs() {
        let root_toml = r#"
[workspace.package]
license = "MIT OR Apache-2.0"

[workspace.dependencies]
serde = "1"
unused_dep = "0.1"
"#;
        let root_info = parse_workspace_root_manifest(root_toml);
        assert_eq!(
            root_info.workspace_license.as_deref(),
            Some("MIT OR Apache-2.0")
        );
        assert_eq!(root_info.workspace_deps, vec!["serde", "unused_dep"]);

        let member_toml = r#"
[package]
name = "demo"
license.workspace = true

[dependencies]
serde.workspace = true
"#;
        let member_info = parse_member_manifest_governance(member_toml);
        assert_eq!(member_info.license, MemberLicense::Workspace);
        assert!(member_info.referenced_deps.contains("serde"));
        assert!(!member_info.referenced_deps.contains("unused_dep"));
    }

    #[test]
    fn parse_json_string_preserves_multibyte_utf8() {
        let input = "\"café 日本語 🚀 \\u00e9\"";
        let mut idx = 0;
        let decoded = parse_json_string(input.as_bytes(), &mut idx).unwrap();
        assert_eq!(decoded, "café 日本語 🚀 é");
        assert_eq!(idx, input.len());
    }

    #[test]
    fn extract_prod_env_var_literals_ignores_braces_in_test_strings_and_comments() {
        let src = r##"
fn prod() {
    let _ = std::env::var("HOME");
}

#[cfg(test)]
mod tests {
    #[test]
    fn tricky() {
        // stray closing brace in comment: }}}
        let _s = "stray closing braces in string }}}";
        let _r = r#"raw closing braces }}}"#;
        /* block comment }}} */
        let _ = std::env::var("TEST_ONLY_SECRET_VAR");
    }
}
"##;
        let vars = extract_prod_env_var_literals(src);
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].1, "HOME");
    }

    #[test]
    fn parse_manifest_handles_dependency_alias_package_key_after_version() {
        let toml = r#"
[package]
name = "cli-anything-codegen"

[dependencies.wire_alias]
version = "0.7.0"
package = "cli-anything-wire"

[dependencies.plain_dep]
version = "1.0"
"#;
        let parsed = parse_manifest(toml, Path::new("Cargo.toml")).unwrap();
        assert_eq!(parsed.name, "cli-anything-codegen");
        assert!(parsed.dependencies.contains(&"cli-anything-wire".to_string()));
        assert!(!parsed.dependencies.contains(&"wire_alias".to_string()));
        assert!(parsed.dependencies.contains(&"plain_dep".to_string()));
    }

    #[test]
    fn check_workflow_action_pins_catches_extra_whitespace_after_dash() {
        let workflow = r#"
steps:
  -  uses: actions/checkout@v4
  -	uses: actions/cache@v4
  -  uses: actions/setup-node@0123456789abcdef0123456789abcdef01234567
"#;
        let violations = check_workflow_action_pins(workflow, ".github/workflows/ci.yml");
        assert_eq!(violations.len(), 2);
        assert!(violations[0].contains("actions/checkout@v4"));
        assert!(violations[1].contains("actions/cache@v4"));
    }
}


