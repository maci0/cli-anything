use crate::workspace::write_atomic;
use cli_anything_codegen::{SkillBudget, lint_skill};
use cli_anything_evidence::{ErrorKind, EvidenceLedger, ToolError, sha256_hex};
use cli_anything_ir::{
    Cardinality, CliSpecDocument, OutputKind, PaginationStyle, Severity, TargetSpec, WireExchange,
    validate_clispec,
};
use cli_anything_wire::{CassetteLockfile, scan_for_unredacted_secrets};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

/// Result of a single deterministic verification gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateCheckResult {
    pub gate: String,
    pub passed: bool,
    pub score: u8,
    pub findings: Vec<String>,
}

/// Aggregated report produced by [`run_workspace_gate`] and written to `reports/gate-report.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateReport {
    pub passed: bool,
    pub overall_score: u8,
    pub gates: Vec<GateCheckResult>,
}

type FileCache = HashMap<PathBuf, String>;

fn read_cached_regular(
    cache: &mut FileCache,
    path: PathBuf,
    max_bytes: usize,
) -> Result<&str, std::io::Error> {
    if !cache.contains_key(&path) {
        let content = crate::safefile::read_regular_string_bounded(&path, max_bytes)?;
        cache.insert(path.clone(), content);
    }
    Ok(cache.get(&path).map(String::as_str).unwrap_or(""))
}

fn read_cached_plain(cache: &mut FileCache, path: PathBuf) -> Result<&str, std::io::Error> {
    if !cache.contains_key(&path) {
        let content = fs::read_to_string(&path)?;
        cache.insert(path.clone(), content);
    }
    Ok(cache.get(&path).map(String::as_str).unwrap_or(""))
}

/// Runs all five deterministic verification gates on a `.cli-anything` workspace
/// (`wire_fidelity`, `clispec_conformance`, `skill_budget`, `output_ux`, `security_hygiene`)
/// and persists the structured report atomically to `reports/gate-report.json`.
pub fn run_workspace_gate(ws_dir: &Path) -> Result<GateReport, ToolError> {
    if !ws_dir.is_dir() {
        return Err(ToolError::new(
            ErrorKind::NotFound,
            format!("workspace directory '{}' does not exist", ws_dir.display()),
        )
        .with_hint("Run 'cli-anything synthesize' first to initialize a workspace"));
    }

    let mut cache: FileCache = HashMap::with_capacity(16);
    let target = load_target_spec(ws_dir, &mut cache);
    let clispec = load_clispec(ws_dir, &mut cache);

    let g1 = gate_wire_fidelity(
        ws_dir,
        target.as_ref().ok(),
        clispec.as_ref().ok(),
        &mut cache,
    );
    let g2 = gate_clispec_conformance(&clispec);
    let g3 = gate_skill_budget(
        ws_dir,
        target.as_ref().ok(),
        clispec.as_ref().ok(),
        &mut cache,
    );
    let g4 = gate_output_ux(ws_dir, clispec.as_ref().ok(), &mut cache);
    let g5 = gate_security_hygiene(ws_dir, &mut cache);

    let gates = vec![g1, g2, g3, g4, g5];
    let score_sum: u32 = gates.iter().map(|g| u32::from(g.score)).sum();
    let overall_score = (score_sum / (gates.len() as u32)) as u8;
    let passed = gates.iter().all(|g| g.passed);

    let report = GateReport {
        passed,
        overall_score,
        gates,
    };

    let mut report_json = serde_json::to_string_pretty(&report).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to serialize gate-report.json: {e}"),
        )
    })?;
    report_json.push('\n');
    write_atomic(
        &ws_dir.join("reports/gate-report.json"),
        report_json.as_bytes(),
    )?;

    Ok(report)
}

const MAX_GATE_FILE_BYTES: usize = 32 * 1024 * 1024;

fn load_target_spec(ws_dir: &Path, cache: &mut FileCache) -> Result<TargetSpec, String> {
    let path = ws_dir.join("specs/target-ir.json");
    let raw = read_cached_regular(cache, path, MAX_GATE_FILE_BYTES)
        .map_err(|e| format!("missing specs/target-ir.json: {e}"))?;
    serde_json::from_str(raw).map_err(|e| format!("invalid specs/target-ir.json: {e}"))
}

fn load_clispec(ws_dir: &Path, cache: &mut FileCache) -> Result<CliSpecDocument, String> {
    let path = ws_dir.join("specs/clispec.v0.3.json");
    let raw = read_cached_regular(cache, path, MAX_GATE_FILE_BYTES)
        .map_err(|e| format!("missing specs/clispec.v0.3.json: {e}"))?;
    serde_json::from_str(raw).map_err(|e| format!("invalid specs/clispec.v0.3.json: {e}"))
}

fn gate_wire_fidelity(
    ws_dir: &Path,
    target: Option<&TargetSpec>,
    clispec: Option<&CliSpecDocument>,
    cache: &mut FileCache,
) -> GateCheckResult {
    let mut findings = Vec::new();

    // 1. Verify cassettes/cases.json SHA-256 lockfile integrity and JSONL exchange counts in one read.
    let cassettes_dir = ws_dir.join("cassettes");
    let cases_path = cassettes_dir.join("cases.json");
    match read_cached_regular(cache, cases_path, MAX_GATE_FILE_BYTES) {
        Err(e) => findings.push(format!("missing cassettes/cases.json: {e}")),
        Ok(raw) => match serde_json::from_str::<CassetteLockfile>(raw) {
            Err(e) => findings.push(format!("invalid cassettes/cases.json: {e}")),
            Ok(lock) => {
                let mut verify_failed = false;
                for (name, meta) in &lock.cases {
                    let cpath = cassettes_dir.join(&meta.file);
                    let raw_str = match read_cached_plain(cache, cpath.clone()) {
                        Ok(s) => s,
                        Err(e) => {
                            findings.push(format!(
                                "cassette SHA-256 verification failed: cassette '{name}' missing at '{}': {e}",
                                cpath.display()
                            ));
                            verify_failed = true;
                            break;
                        }
                    };
                    let actual = sha256_hex(raw_str.as_bytes());
                    if actual != meta.sha256 {
                        findings.push(format!(
                            "cassette SHA-256 verification failed: cassette '{name}' digest mismatch: expected {}, got {actual}",
                            meta.sha256
                        ));
                        verify_failed = true;
                        break;
                    }
                }
                if !verify_failed {
                    for (name, meta) in &lock.cases {
                        let cpath = cassettes_dir.join(&meta.file);
                        let raw_str = cache.get(&cpath).map(String::as_str).unwrap_or("");
                        let mut count = 0usize;
                        let mut parse_err = None;
                        for (idx, line) in raw_str.lines().enumerate() {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            if let Err(e) = serde_json::from_str::<WireExchange>(trimmed) {
                                parse_err = Some(format!(
                                    "invalid cassette JSONL at '{}': line {}: {e}",
                                    cpath.display(),
                                    idx + 1
                                ));
                                break;
                            }
                            count += 1;
                        }
                        if let Some(msg) = parse_err {
                            findings.push(format!("cassette '{name}' failed to parse: {msg}"));
                        } else if count != meta.exchanges {
                            findings.push(format!(
                                "cassette '{name}' exchange count mismatch: cases.json={}, actual={count}",
                                meta.exchanges
                            ));
                        }
                    }
                }
            }
        },
    }

    // 2. Load evidence ledger.
    let ledger_path = ws_dir.join("evidence/ledger.jsonl");
    let ledger = match read_cached_regular(cache, ledger_path, MAX_GATE_FILE_BYTES) {
        Err(e) => {
            findings.push(format!("missing evidence/ledger.jsonl: {e}"));
            None
        }
        Ok(raw) => match EvidenceLedger::from_jsonl(raw) {
            Err(err) => {
                findings.push(format!("invalid evidence/ledger.jsonl: {}", err.message));
                None
            }
            Ok(l) => Some(l),
        },
    };

    // 3. Cross-check every TargetSpec endpoint against evidence ledger and compiled clispec.
    match (target, clispec) {
        (None, _) => findings.push("cannot verify wire fidelity: specs/target-ir.json missing or invalid".to_string()),
        (_, None) => findings.push("cannot verify wire fidelity: specs/clispec.v0.3.json missing or invalid".to_string()),
        (Some(target), Some(clispec)) => {
            let cmd_map: BTreeMap<&str, _> = clispec
                .commands
                .iter()
                .map(|c| (c.name.as_str(), c))
                .collect();

            for ep in &target.endpoints {
                if ep.evidence_ids.is_empty() {
                    findings.push(format!(
                        "endpoint '{}' ({} {}) has no evidence_ids",
                        ep.command_path, ep.method, ep.path_template
                    ));
                } else if let Some(ref l) = ledger {
                    for ev_id in &ep.evidence_ids {
                        if l.get(ev_id).is_none() {
                            findings.push(format!(
                                "endpoint '{}' references missing evidence id '{}'",
                                ep.command_path, ev_id
                            ));
                        }
                    }
                }

                match cmd_map.get(ep.command_path.as_str()) {
                    None => findings.push(format!(
                        "endpoint '{}' missing from specs/clispec.v0.3.json",
                        ep.command_path
                    )),
                    Some(cmd) => {
                        if cmd.effects != ep.effects {
                            findings.push(format!(
                                "command '{}' effects mismatch: target={:?}, clispec={:?}",
                                ep.command_path, ep.effects, cmd.effects
                            ));
                        }
                        if cmd.output_kind != ep.output_kind {
                            findings.push(format!(
                                "command '{}' output_kind mismatch: target={:?}, clispec={:?}",
                                ep.command_path, ep.output_kind, cmd.output_kind
                            ));
                        }
                    }
                }
            }

            // Detect unbacked / hallucinated commands present in clispec but not in TargetSpec.
            let mut expected_names: BTreeSet<&str> = BTreeSet::from([
                "schema",
                "doctor",
                "version",
                "completions",
                "mcp-serve",
            ]);
            for ep in &target.endpoints {
                expected_names.insert(ep.command_path.as_str());
            }
            if !matches!(target.auth, cli_anything_ir::AuthFlow::None) {
                expected_names.insert("auth status");
                expected_names.insert("auth login");
                expected_names.insert("auth logout");
                expected_names.insert("auth profiles");
            }
            for cmd in &clispec.commands {
                if !expected_names.contains(cmd.name.as_str()) {
                    findings.push(format!(
                        "clispec declares command '{}' not backed by specs/target-ir.json",
                        cmd.name
                    ));
                }
            }
        }
    }

    let penalty = (findings.len() * 20).min(100) as u8;
    GateCheckResult {
        gate: "wire_fidelity".to_string(),
        passed: findings.is_empty(),
        score: 100u8.saturating_sub(penalty),
        findings,
    }
}

fn gate_clispec_conformance(clispec: &Result<CliSpecDocument, String>) -> GateCheckResult {
    match clispec {
        Err(msg) => GateCheckResult {
            gate: "clispec_conformance".to_string(),
            passed: false,
            score: 0,
            findings: vec![msg.clone()],
        },
        Ok(doc) => {
            let report = validate_clispec(doc);
            let findings = report
                .findings
                .iter()
                .map(|f| {
                    let sev = match f.severity {
                        Severity::Error => "error",
                        Severity::Warning => "warning",
                    };
                    format!("[{sev}] {} ({}): {}", f.code, f.path, f.message)
                })
                .collect();
            GateCheckResult {
                gate: "clispec_conformance".to_string(),
                passed: report.valid && report.error_count == 0,
                score: report.score,
                findings,
            }
        }
    }
}

fn gate_skill_budget(
    ws_dir: &Path,
    target: Option<&TargetSpec>,
    clispec: Option<&CliSpecDocument>,
    cache: &mut FileCache,
) -> GateCheckResult {
    let skill_path = resolve_skill_path(ws_dir, target);
    let Some(path) = skill_path else {
        return GateCheckResult {
            gate: "skill_budget".to_string(),
            passed: false,
            score: 0,
            findings: vec![
                "generated SKILL.md not found under generated/skills/; run 'cli-anything generate <ws>'"
                    .to_string(),
            ],
        };
    };

    let content = match read_cached_plain(cache, path.clone()) {
        Ok(c) => c,
        Err(e) => {
            return GateCheckResult {
                gate: "skill_budget".to_string(),
                passed: false,
                score: 0,
                findings: vec![format!("failed to read '{}': {e}", path.display())],
            };
        }
    };

    let budget = SkillBudget::default();
    let report = lint_skill(content, clispec, &budget);
    let mut findings: Vec<String> = report
        .findings
        .iter()
        .map(|f| {
            let sev = match f.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            };
            format!("[{sev}] {}: {}", f.code, f.message)
        })
        .collect();

    let mut error_count = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warning_count = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();

    if report.body_words > budget.max_body_words {
        error_count += 1;
        findings.push(format!(
            "SKILL.md body has {} words, exceeding budget of {}",
            report.body_words, budget.max_body_words
        ));
    }

    let passed = report.passed && report.body_words <= budget.max_body_words;
    let penalty = (error_count * 25)
        .saturating_add(warning_count * 5)
        .min(100) as u8;

    GateCheckResult {
        gate: "skill_budget".to_string(),
        passed,
        score: 100u8.saturating_sub(penalty),
        findings,
    }
}

fn resolve_skill_path(ws_dir: &Path, target: Option<&TargetSpec>) -> Option<PathBuf> {
    if let Some(t) = target {
        let direct = ws_dir
            .join("generated/skills")
            .join(&t.cli_name)
            .join("SKILL.md");
        if direct.is_file() {
            return Some(direct);
        }
    }
    let skills_root = ws_dir.join("generated/skills");
    let entries = fs::read_dir(skills_root).ok()?;
    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let candidate = entry.path().join("SKILL.md");
        if candidate.is_file() {
            candidates.push(candidate);
        }
    }
    candidates.sort();
    candidates.into_iter().next()
}

fn gate_output_ux(
    ws_dir: &Path,
    clispec: Option<&CliSpecDocument>,
    cache: &mut FileCache,
) -> GateCheckResult {
    let mut findings = Vec::new();

    // 1. Verify required generated companion specs and Rust CLI source exist.
    let usage_path = ws_dir.join("specs/usage.kdl");
    match read_cached_plain(cache, usage_path) {
        Err(e) => findings.push(format!("missing specs/usage.kdl: {e}")),
        Ok(s) if s.trim().is_empty() => findings.push("specs/usage.kdl is empty".to_string()),
        Ok(_) => {}
    }

    let opencli_path = ws_dir.join("specs/opencli.json");
    match read_cached_plain(cache, opencli_path) {
        Err(e) => findings.push(format!("missing specs/opencli.json: {e}")),
        Ok(s) => match serde_json::from_str::<serde::de::IgnoredAny>(s) {
            Err(e) => findings.push(format!("invalid JSON in specs/opencli.json: {e}")),
            Ok(_) if !s.trim_start().starts_with('{') => {
                findings.push("specs/opencli.json root must be a JSON object".to_string());
            }
            Ok(_) => {}
        },
    }

    let main_rs_path = ws_dir.join("generated/src/main.rs");
    match read_cached_plain(cache, main_rs_path) {
        Err(e) => findings.push(format!("missing generated/src/main.rs: {e}")),
        Ok(s) if s.trim().is_empty() => {
            findings.push("generated/src/main.rs is empty".to_string());
        }
        Ok(s) => {
            if s.contains("wrb.fr") || s.contains(")]}'") {
                findings.push(
                    "generated/src/main.rs contains raw protocol framing markers".to_string(),
                );
            }
        }
    }

    // 2. Verify clispec structured output fields and bounded pagination contracts.
    match clispec {
        None => findings.push("cannot verify output UX: specs/clispec.v0.3.json missing or invalid".to_string()),
        Some(doc) => {
            if doc.output.tty != "text" || doc.output.piped != "json" {
                findings.push(format!(
                    "clispec output defaults should be tty='text' and piped='json' (got tty='{}', piped='{}')",
                    doc.output.tty, doc.output.piped
                ));
            }
            for cmd in &doc.commands {
                if cmd.output_kind == OutputKind::Data {
                    if cmd.output_fields.is_empty() && cmd.stdout_schema.is_none() {
                        findings.push(format!(
                            "data command '{}' lacks structured output_fields or stdout_schema",
                            cmd.name
                        ));
                    }
                    if cmd.cardinality == Some(Cardinality::Unbounded) {
                        let has_bounded_pagination = cmd.pagination.as_ref().is_some_and(|p| {
                            p.style != PaginationStyle::None && p.limit_arg.is_some()
                        });
                        if !has_bounded_pagination {
                            findings.push(format!(
                                "unbounded command '{}' must declare cursor/offset pagination with limit_arg",
                                cmd.name
                            ));
                        }
                        if cmd.fields_arg.is_none() {
                            findings.push(format!(
                                "unbounded command '{}' must declare fields_arg for projection",
                                cmd.name
                            ));
                        }
                    }
                }
            }
        }
    }

    let penalty = (findings.len() * 20).min(100) as u8;
    GateCheckResult {
        gate: "output_ux".to_string(),
        passed: findings.is_empty(),
        score: 100u8.saturating_sub(penalty),
        findings,
    }
}

fn gate_security_hygiene(ws_dir: &Path, cache: &mut FileCache) -> GateCheckResult {
    let mut findings = Vec::new();

    // 1. Scan all workspace cassettes, evidence, specs, config, and generated files for secrets,
    // reusing already-cached file contents from earlier gates to avoid redundant disk reads.
    let files = collect_scannable_files(ws_dir);
    let cargo_path = ws_dir.join("generated/Cargo.toml");
    let main_path = ws_dir.join("generated/src/main.rs");
    for file in files {
        if let Ok(content) = read_cached_plain(cache, file.clone()) {
            let rel = file
                .strip_prefix(ws_dir)
                .unwrap_or(&file)
                .to_string_lossy()
                .replace('\\', "/");
            for hit in scan_for_unredacted_secrets(content) {
                findings.push(format!("{rel}: {hit}"));
            }
            if rel.starts_with("generated/src/") && contains_unsafe_usage(content) {
                findings.push(format!("{rel}: contains unsafe code or allow(unsafe_code)"));
            }
        }
    }

    // 2. Verify `unsafe_code = "forbid"` in generated Cargo.toml or `#![forbid(unsafe_code)]` in src/main.rs.
    let _ = read_cached_plain(cache, cargo_path.clone());
    let _ = read_cached_plain(cache, main_path.clone());
    let cargo_text = cache.get(&cargo_path).map(String::as_str);
    let main_text = cache.get(&main_path).map(String::as_str);

    if cargo_text.is_none() {
        findings.push("missing generated/Cargo.toml".to_string());
    }
    if main_text.is_none() {
        findings.push("missing generated/src/main.rs".to_string());
    }

    if let (Some(cargo), Some(main)) = (cargo_text, main_text)
        && !has_unsafe_forbid(cargo, main)
    {
        findings.push(
            "generated crate must enforce unsafe_code = \"forbid\" in generated/Cargo.toml or #![forbid(unsafe_code)] in generated/src/main.rs"
                .to_string(),
        );
    }

    let penalty = (findings.len() * 25).min(100) as u8;
    GateCheckResult {
        gate: "security_hygiene".to_string(),
        passed: findings.is_empty(),
        score: 100u8.saturating_sub(penalty),
        findings,
    }
}

fn collect_scannable_files(ws_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for top in ["cli-anything.toml", "obligations.toml", "rules.jsonl"] {
        let p = ws_dir.join(top);
        if p.is_file() {
            out.push(p);
        }
    }
    for subdir in ["cassettes", "evidence", "specs", "generated"] {
        let dir = ws_dir.join(subdir);
        if dir.is_dir() {
            walk_dir_sorted(&dir, &mut out);
        }
    }
    out.sort();
    out
}

fn walk_dir_sorted(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && matches!(name, "target" | ".git")
        {
            continue;
        }
        if path.is_dir() {
            walk_dir_sorted(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn has_unsafe_forbid(cargo_toml: &str, main_rs: &str) -> bool {
    if main_rs.contains("#![forbid(unsafe_code)]") {
        return true;
    }
    if let Ok(parsed) = toml::from_str::<toml::Value>(cargo_toml)
        && let Some(val) = parsed
            .get("lints")
            .and_then(|l| l.get("rust"))
            .and_then(|r| r.get("unsafe_code"))
            .and_then(|u| u.as_str())
        && val == "forbid"
    {
        return true;
    }
    cargo_toml.lines().any(|line| {
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        compact.contains("unsafe_code=\"forbid\"")
    })
}

fn contains_unsafe_usage(rust_src: &str) -> bool {
    rust_src.contains("allow(unsafe_code)")
        || rust_src.contains("unsafe {")
        || rust_src.contains("unsafe fn ")
}
