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
    "crates/cli-anything-wire/src/pcap.rs",
    "crates/cli-anything-wire/src/proxy.rs",
    "crates/cli-anything-wire/src/selftest.rs",
    "crates/cli-anything-wire/src/signing.rs",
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
        "schemas" => run_schemas(&root),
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
    println!("    layers    Enforce strict downward crate layering (L0a < L0b < L1a < L1b < L2 < L3 < L4 < L5)");
    println!("    secrets   Scan workspace files for unredacted JWTs, API keys, and PEM private keys");
    println!("    schemas   Validate cli-anything's own clispec v0.3 schema and SKILL.md");
    println!("    sbom      Emit zero-dependency CycloneDX 1.5 SBOM to target/sbom.cdx.json");
    println!("    ci        Run layers -> secrets -> clippy -> test -> schemas -> selftest -> score --binary");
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

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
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
        } else if let Some(sub) = section
            .strip_prefix("dependencies.")
            .or_else(|| section.strip_prefix("build-dependencies."))
        {
            let dep_key = unquote_toml_string(sub.trim());
            if let Some((key, val)) = line.split_once('=')
                && key.trim() == "package"
            {
                let actual = unquote_toml_string(val.trim());
                if !actual.is_empty() {
                    out.dependencies.push(actual);
                    continue;
                }
            }
            if !dep_key.is_empty() && !out.dependencies.contains(&dep_key) {
                out.dependencies.push(dep_key);
            }
        }
    }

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

fn run_ci(root: &Path) -> Result<(), String> {
    println!("==> [xtask ci] Running full workspace verification pipeline");
    run_layers(root)?;
    run_secrets(root)?;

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

    run_schemas(root)?;

    let bin = cli_binary_path(root);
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
    env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"))
}

fn target_dir_path(root: &Path) -> PathBuf {
    env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"))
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
}
