#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 3: Unified `ToolMeta` registry, `.cli-anything` workspace synthesis & atomic
//! persistence, deterministic 5-gate verifier, obligations tracking, offline TCP cassette
//! replay verification, environment `doctor`, and full planted-mutation `selftest`.

pub mod diagnostics;
pub mod gate;
pub mod plugins;
pub mod refine;
pub mod replay_verify;
pub mod safefile;
pub mod scorer;
pub mod setup;
pub mod skill_eval;
pub mod telemetry;
pub mod tools;
pub mod wasm_host;
pub mod workspace;

pub use cli_anything_codegen::{DistArtifacts, GeneratedArtifacts, SkillBudget, SkillLintReport};
pub use cli_anything_inspect::{FusionConflict, InspectionSummary};
pub use cli_anything_wire::{
    DriftEntry, DriftKind, DriftReport, ShadowMismatch, ShadowReport, WireDiffReport,
};
pub use diagnostics::{DoctorCheck, DoctorReport, FullSelftestReport, doctor_report, run_full_selftest};
pub use gate::{GateCheckResult, GateReport, run_workspace_gate};
pub use plugins::{
    PluginEntry, PluginVerifyReport, PluginsReport, RegistryBuildReport, build_registry_index,
    list_workspace_plugins, verify_workspace_plugins,
};
pub use refine::{
    AgentRefineResult, RefineReport, RuleEntry, add_workspace_rule, list_workspace_rules,
    refine_with_agent, refine_workspace, waive_workspace_obligation,
};
pub use replay_verify::{
    ReplayVerificationReport, replay_workspace_cassettes, replay_workspace_chaos,
};
pub use safefile::{
    CheckpointEntry, WorkspaceLock, acquire_workspace_lock, append_checkpoint,
    atomic_write_checked, load_checkpoints,
};
pub use scorer::{BinaryScorecard, RuntimeProbeResult, score_binary};
pub use setup::{SetupAction, SetupReport, setup_agent_skill};
pub use skill_eval::{SkillEvalCaseResult, SkillEvalReport, run_workspace_skill_eval};
pub use telemetry::{
    DEFAULT_SERVICE_NAME, MetricSample, TELEMETRY_ENV_VAR, TelemetryCollector, TelemetryConfig,
};
pub use tools::{ToolMeta, all_tools, find_tool, tools_for_families};
pub use wasm_host::{WasmExecConfig, WasmExecResult, execute_wasm_i32_fn};
pub use workspace::{
    ObligationItem, ObligationsReport, SynthesizeResult, WorkspaceConfig,
    capture_browser_cdp_session, capture_proxy_session, generate_for_workspace,
    generate_workspace_dev_ca, import_cdp_log_to_workspace, import_pcap_to_workspace,
    synthesize_workspace, workspace_obligations,
};

use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::{
    CliSpecDocument, ConformanceReport, PolicyMode, TargetSpec, compile_target_to_clispec,
    validate_clispec,
};
use cli_anything_wire::{
    NormalizerConfig, classify_drift, diff_exchanges, load_cassette_jsonl, render_drift_markdown,
    run_shadow_compare,
};
use std::fs;
use std::path::Path;

/// Reads and validates a `clispec` v0.3 JSON document from disk, returning its 3-layer
/// conformance report and 0–100 score.
pub fn score_clispec_file(path: &Path) -> Result<ConformanceReport, ToolError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("cannot read clispec schema '{}': {e}", path.display()),
        )
    })?;
    let doc: CliSpecDocument = serde_json::from_str(&raw).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid clispec v0.3 JSON in '{}': {e}", path.display()),
        )
        .with_hint("Ensure the file is a valid clispec v0.3 JSON document")
    })?;
    Ok(validate_clispec(&doc))
}

/// Facade over `cli_anything_inspect::inspect_path` so L4 (`cli-anything-mcp`) can
/// inspect targets without violating strict L3/L4 crate layering.
pub fn inspect_target(path: &Path, policy: PolicyMode) -> Result<InspectionSummary, ToolError> {
    cli_anything_inspect::inspect_path(path, policy)
}

/// Reads a `SKILL.md` file (and optional `clispec` v0.3 JSON schema) and runs `lint_skill`.
pub fn lint_skill_file(
    skill_path: &Path,
    clispec_path: Option<&Path>,
    max_words: Option<usize>,
    max_tokens: Option<usize>,
) -> Result<SkillLintReport, ToolError> {
    let content = fs::read_to_string(skill_path).map_err(|e| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("cannot read skill file '{}': {e}", skill_path.display()),
        )
    })?;

    let clispec = match clispec_path {
        Some(p) => {
            let raw = fs::read_to_string(p).map_err(|e| {
                ToolError::new(
                    ErrorKind::NotFound,
                    format!("cannot read clispec schema '{}': {e}", p.display()),
                )
            })?;
            let doc: CliSpecDocument = serde_json::from_str(&raw).map_err(|e| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("invalid clispec JSON in '{}': {e}", p.display()),
                )
            })?;
            Some(doc)
        }
        None => None,
    };

    let mut budget = SkillBudget::default();
    if let Some(words) = max_words {
        budget.max_body_words = words;
    }
    if let Some(tokens) = max_tokens {
        budget.max_body_tokens = tokens;
    }

    Ok(cli_anything_codegen::lint_skill(
        &content,
        clispec.as_ref(),
        &budget,
    ))
}

/// Loads two `.cassette.jsonl` files and runs deterministic wire diffing.
pub fn diff_cassette_files(
    expected_path: &Path,
    actual_path: &Path,
    normalize_key_order: bool,
    strict_header_order: bool,
) -> Result<WireDiffReport, ToolError> {
    let expected = load_cassette_jsonl(expected_path)?;
    let actual = load_cassette_jsonl(actual_path)?;
    let cfg = NormalizerConfig {
        json_key_order: normalize_key_order,
        strict_header_order,
        ..NormalizerConfig::default()
    };
    Ok(diff_exchanges(&expected, &actual, &cfg))
}

/// Replays the workspace's locked baseline cassette against local loopback replay and
/// optionally compares against a candidate/live upstream cassette, classifying drift
/// and writing `reports/drift-report.md` atomically.
pub fn run_workspace_drift(
    ws_dir: &Path,
    candidate_cassette: Option<&Path>,
) -> Result<DriftReport, ToolError> {
    let (_cassette_file, baseline) = replay_verify::load_workspace_cassette(ws_dir)?;
    let (expected_http1, actual_replayed) = replay_verify::replay_exchanges_locally(&baseline)?;

    let candidate_exchanges = match candidate_cassette {
        Some(path) => {
            let mut exs = load_cassette_jsonl(path)?;
            for ex in &mut exs {
                ex.request.protocol = cli_anything_ir::TransportProtocol::Http11;
                ex.request.content_encoding = cli_anything_ir::ContentEncoding::Identity;
                ex.response.protocol = cli_anything_ir::TransportProtocol::Http11;
                ex.response.content_encoding = cli_anything_ir::ContentEncoding::Identity;
            }
            Some(exs)
        }
        None => None,
    };

    let report = classify_drift(
        "captured",
        &expected_http1,
        candidate_exchanges.as_deref(),
        &actual_replayed,
        &NormalizerConfig::default(),
    );

    let md = render_drift_markdown(&report);
    atomic_write_checked(&ws_dir.join("reports/drift-report.md"), md.as_bytes(), false)?;

    Ok(report)
}

/// Runs strictly read-only (`GET`, `HEAD`, `OPTIONS`) shadow comparison over the workspace's
/// locked cassette exchanges against `primary_url` and `candidate_url`.
pub fn run_workspace_shadow(
    ws_dir: &Path,
    primary_url: &str,
    candidate_url: &str,
) -> Result<ShadowReport, ToolError> {
    let (_cassette_file, exchanges) = replay_verify::load_workspace_cassette(ws_dir)?;
    let readonly_exchanges: Vec<_> = exchanges
        .into_iter()
        .filter(|ex| {
            matches!(
                ex.request.method.to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "OPTIONS"
            )
        })
        .collect();

    run_shadow_compare(
        primary_url,
        candidate_url,
        &readonly_exchanges,
        &NormalizerConfig::default(),
    )
}

/// Computes `SKILL.md` word/token metrics and `clispec` v0.3 score for `ws_dir` and
/// emits hardened release workflow, Homebrew formula, `mise.toml`, CycloneDX SBOM, and
/// registry manifest under `<ws_dir>/dist/`.
pub fn generate_workspace_dist(ws_dir: &Path) -> Result<DistArtifacts, ToolError> {
    let ir_path = ws_dir.join("specs/target-ir.json");
    let raw_ir = fs::read_to_string(&ir_path).map_err(|e| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("cannot read workspace TargetSpec '{}': {e}", ir_path.display()),
        )
    })?;
    let target: TargetSpec = serde_json::from_str(&raw_ir).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid TargetSpec JSON in '{}': {e}", ir_path.display()),
        )
    })?;

    let clispec_path = ws_dir.join("specs/clispec.v0.3.json");
    let spec: CliSpecDocument = match fs::read_to_string(&clispec_path) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!("invalid clispec JSON in '{}': {e}", clispec_path.display()),
            )
        })?,
        Err(_) => compile_target_to_clispec(&target),
    };
    let clispec_score = validate_clispec(&spec).score;

    let skill_path = ws_dir
        .join("generated/skills")
        .join(&target.cli_name)
        .join("SKILL.md");
    let (skill_words, skill_tokens) = match fs::read_to_string(&skill_path) {
        Ok(content) => {
            let lint = cli_anything_codegen::lint_skill(
                &content,
                Some(&spec),
                &SkillBudget::default(),
            );
            (lint.body_words, lint.estimated_tokens)
        }
        Err(_) => (0, 0),
    };

    cli_anything_codegen::generate_dist_artifacts(
        &target,
        &spec,
        skill_words,
        skill_tokens,
        clispec_score,
        ws_dir,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_WS_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_ws(label: &str) -> PathBuf {
        let id = TEST_WS_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cli-anything-engine-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_har_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/sample-todo.har")
    }

    #[test]
    fn tool_registry_covers_all_six_families_with_unique_ids() {
        let tools = all_tools();
        assert!(!tools.is_empty());
        let mut ids = BTreeSet::new();
        let mut families = BTreeSet::new();
        for tool in tools {
            assert!(ids.insert(tool.id), "duplicate tool id {}", tool.id);
            families.insert(tool.family);
        }
        for required in ["inspect", "capture", "wire", "codegen", "verify", "workspace"] {
            assert!(families.contains(required), "missing family {required}");
        }
        assert!(find_tool("gate").is_some());
        assert!(find_tool("nonexistent").is_none());
        let verify_only = tools_for_families(&["verify".to_string()]);
        assert!(!verify_only.is_empty());
        assert!(verify_only.iter().all(|t| t.family == "verify"));
    }

    #[test]
    fn synthesize_generate_replay_obligations_and_gate_end_to_end() {
        let ws = temp_ws("e2e");
        let synth = synthesize_workspace(
            &sample_har_path(),
            "acme-todo",
            &ws,
            PolicyMode::CleanRoom,
        )
        .unwrap();

        assert_eq!(synth.cli_name, "acme-todo");
        assert_eq!(synth.endpoints, 4);
        assert_eq!(synth.cassettes_written, 1);
        assert_eq!(synth.redactions, 4);
        assert_eq!(synth.evidence_count, 4);
        assert_eq!(synth.unknowns, 1);
        assert_eq!(synth.clispec_score, 100);

        // Verify all expected workspace files exist and contain zero raw secrets.
        for rel in [
            "cli-anything.toml",
            "evidence/ledger.jsonl",
            "cassettes/captured.cassette.jsonl",
            "cassettes/cases.json",
            "specs/target-ir.json",
            "specs/clispec.v0.3.json",
            "obligations.toml",
            "rules.jsonl",
        ] {
            let p = ws.join(rel);
            assert!(p.is_file(), "expected workspace file {rel}");
            let txt = fs::read_to_string(&p).unwrap();
            assert!(
                cli_anything_wire::scan_for_unredacted_secrets(&txt).is_empty(),
                "secret leaked in {rel}"
            );
        }

        // Obligations start with 1 pending residual unknown (unk_rate_limit).
        let ob = workspace_obligations(&ws).unwrap();
        assert!(!ob.all_satisfied);
        assert_eq!(ob.pending_count, 1);
        assert!(ob.items.iter().any(|i| i.id == "unk_rate_limit" && i.status == "pending"));

        // Replay cassettes over real local TCP server.
        let replay = replay_workspace_cassettes(&ws).unwrap();
        assert!(replay.passed, "replay diff findings: {:?}", replay.diff.findings);
        assert_eq!(replay.exchanges_replayed, 4);
        assert_eq!(replay.status_matches, 4);

        // Score persisted clispec file.
        let score = score_clispec_file(&ws.join("specs/clispec.v0.3.json")).unwrap();
        assert!(score.valid);
        assert_eq!(score.score, 100);

        // Generate workspace CLI + SKILL.md + usage.kdl + opencli.json.
        let artifacts = generate_for_workspace(&ws).unwrap();
        assert!(artifacts.skill_path.is_file());
        assert!(artifacts.usage_path.is_file());
        assert!(artifacts.opencli_path.is_file());

        // Run all 5 deterministic gates.
        let gate_report = run_workspace_gate(&ws).unwrap();
        assert!(
            gate_report.passed,
            "expected all 5 gates to pass, got: {:#?}",
            gate_report
        );
        assert_eq!(gate_report.gates.len(), 5);
        assert!(ws.join("reports/gate-report.json").is_file());

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn gate_detects_tampered_cassette_and_leaked_secret() {
        let ws = temp_ws("tamper");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();
        generate_for_workspace(&ws).unwrap();

        // Tamper with cassette and inject a synthetic AWS-style key (built dynamically so
        // static workspace secret scanners never see a raw literal in source).
        let synthetic_key = format!("{}{}", "AKIA", "1234567890ABCDEF");
        fs::write(
            ws.join("cassettes/captured.cassette.jsonl"),
            format!("{{\"tampered\":\"{synthetic_key}\"}}\n"),
        )
        .unwrap();

        let report = run_workspace_gate(&ws).unwrap();
        assert!(!report.passed);
        let wire_gate = report.gates.iter().find(|g| g.gate == "wire_fidelity").unwrap();
        assert!(!wire_gate.passed);
        let sec_gate = report
            .gates
            .iter()
            .find(|g| g.gate == "security_hygiene")
            .unwrap();
        assert!(!sec_gate.passed);

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn synthesize_supports_openapi_json() {
        let ws = temp_ws("openapi");
        let spec_path = ws.join("petstore.json");
        fs::write(
            &spec_path,
            r#"{
              "openapi": "3.0.3",
              "info": { "title": "Petstore", "version": "1.0.0" },
              "servers": [{ "url": "https://pets.example.com" }],
              "paths": {
                "/v1/pets": {
                  "get": { "summary": "List pets" }
                }
              }
            }"#,
        )
        .unwrap();

        let out = ws.join("ws");
        let res = synthesize_workspace(&spec_path, "petstore", &out, PolicyMode::CleanRoom).unwrap();
        assert_eq!(res.endpoints, 1);
        assert_eq!(res.cassettes_written, 0);
        assert_eq!(res.clispec_score, 100);

        let ob = workspace_obligations(&out).unwrap();
        assert!(ob.all_satisfied);
        assert_eq!(ob.pending_count, 0);

        let replay = replay_workspace_cassettes(&out).unwrap();
        assert!(replay.passed);
        assert_eq!(replay.exchanges_replayed, 0);

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn doctor_and_full_selftest_pass() {
        let doc = doctor_report();
        assert!(doc.ok, "doctor checks: {:?}", doc.checks);
        assert!(doc.checks.iter().any(|c| c.name == "rustc" && c.ok));
        assert!(doc.checks.iter().any(|c| c.name == "cargo" && c.ok));
        assert!(doc.checks.iter().any(|c| c.name == "offline_replay" && c.ok));

        let selftest = run_full_selftest();
        assert!(selftest.passed, "selftest report: {:#?}", selftest);
        assert_eq!(selftest.caught_count, selftest.total_count);
        assert!(selftest.total_count >= 9);
    }

    #[test]
    fn invalid_cli_name_is_rejected() {
        let ws = temp_ws("badname");
        let err = synthesize_workspace(
            &sample_har_path(),
            "../escape",
            &ws,
            PolicyMode::CleanRoom,
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Usage);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn gate_catches_skill_bloat_and_missing_unsafe_forbid() {
        let ws = temp_ws("skill_unsafe");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();
        let artifacts = generate_for_workspace(&ws).unwrap();

        // Inflate SKILL.md beyond 200 words.
        let bloated = format!(
            "---\nname: acme-todo\ndescription: Short desc.\n---\n\n# acme-todo\n\nRun `acme-todo schema`.\n\n{}\n",
            "extra ".repeat(230)
        );
        fs::write(&artifacts.skill_path, bloated).unwrap();

        // Remove unsafe_code = "forbid" from generated Cargo.toml and main.rs.
        let cargo_path = ws.join("generated/Cargo.toml");
        let cargo_orig = fs::read_to_string(&cargo_path).unwrap();
        fs::write(&cargo_path, cargo_orig.replace("unsafe_code = \"forbid\"", "")).unwrap();
        let main_path = ws.join("generated/src/main.rs");
        let main_orig = fs::read_to_string(&main_path).unwrap();
        fs::write(&main_path, main_orig.replace("#![forbid(unsafe_code)]", "")).unwrap();

        let report = run_workspace_gate(&ws).unwrap();
        assert!(!report.passed);
        assert!(
            !report
                .gates
                .iter()
                .find(|g| g.gate == "skill_budget")
                .unwrap()
                .passed
        );
        assert!(
            !report
                .gates
                .iter()
                .find(|g| g.gate == "security_hygiene")
                .unwrap()
                .passed
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn gate_catches_hallucinated_command_and_clispec_errors() {
        let ws = temp_ws("hallucinated");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();
        generate_for_workspace(&ws).unwrap();

        let spec_path = ws.join("specs/clispec.v0.3.json");
        let mut doc: CliSpecDocument =
            serde_json::from_str(&fs::read_to_string(&spec_path).unwrap()).unwrap();
        doc.clispec = "0.1".to_string();
        doc.commands.push(cli_anything_ir::CommandSpec {
            name: "ghost invent".to_string(),
            description: "Unbacked hallucinated command".to_string(),
            effects: cli_anything_ir::Effects::ReadOnly,
            output_kind: cli_anything_ir::OutputKind::Data,
            cardinality: Some(cli_anything_ir::Cardinality::Single),
            pagination: None,
            fields_arg: None,
            stream_format: None,
            media_type: None,
            confirmation_bypass_arg: None,
            idempotency_key_arg: None,
            requires_tty: false,
            args: Vec::new(),
            output_fields: Vec::new(),
            stdout_schema: Some(serde_json::json!({})),
            errors: Vec::new(),
        });
        fs::write(&spec_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

        let report = run_workspace_gate(&ws).unwrap();
        assert!(!report.passed);
        assert!(
            !report
                .gates
                .iter()
                .find(|g| g.gate == "wire_fidelity")
                .unwrap()
                .passed
        );
        assert!(
            !report
                .gates
                .iter()
                .find(|g| g.gate == "clispec_conformance")
                .unwrap()
                .passed
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn rules_preserved_on_resynthesis_and_waived_obligations_satisfy() {
        let ws = temp_ws("rules_waive");
        let rule_line = "{\"rule\":\"keep_custom_header\"}\n";
        fs::write(ws.join("rules.jsonl"), rule_line).unwrap();

        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();
        assert_eq!(fs::read_to_string(ws.join("rules.jsonl")).unwrap(), rule_line);

        // Waive the pending residual unknown in obligations.toml.
        let ob_path = ws.join("obligations.toml");
        let ob_raw = fs::read_to_string(&ob_path).unwrap();
        fs::write(&ob_path, ob_raw.replace("status = \"pending\"", "status = \"waived\"")).unwrap();

        let ob = workspace_obligations(&ws).unwrap();
        assert!(ob.all_satisfied);
        assert_eq!(ob.pending_count, 0);

        // Diff cassette against itself -> 100% matched.
        let cpath = ws.join("cassettes/captured.cassette.jsonl");
        let diff = diff_cassette_files(&cpath, &cpath, false, true).unwrap();
        assert!(diff.matched);
        assert_eq!(diff.exchanges_compared, 4);

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn safefile_atomic_write_lockfile_and_checkpoints() {
        let ws = temp_ws("safefile");

        // Regular write + mode_600 check on Unix.
        let secret_cfg = ws.join("creds.json");
        atomic_write_checked(&secret_cfg, b"{\"ok\":true}\n", true).unwrap();
        assert_eq!(fs::read_to_string(&secret_cfg).unwrap(), "{\"ok\":true}\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&secret_cfg).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            // Symlink refusal (TOCTOU guard).
            let link_path = ws.join("link.json");
            std::os::unix::fs::symlink(&secret_cfg, &link_path).unwrap();
            let err = atomic_write_checked(&link_path, b"hack", false).unwrap_err();
            assert_eq!(err.kind, ErrorKind::PolicyDenied);
        }

        // WorkspaceLock acquires exclusively and drops cleanly.
        {
            let lock = acquire_workspace_lock(&ws).unwrap();
            assert!(lock.lock_path().is_file());
            let conflict = acquire_workspace_lock(&ws).unwrap_err();
            assert_eq!(conflict.kind, ErrorKind::Conflict);
        }
        assert!(!ws.join(".cli-anything.lock").exists());
        let lock2 = acquire_workspace_lock(&ws).unwrap();
        drop(lock2);

        // JSONL checkpoints round-trip & stay <= 1 MiB.
        assert!(load_checkpoints(&ws).unwrap().is_empty());
        append_checkpoint(
            &ws,
            &CheckpointEntry {
                step: "synthesize".to_string(),
                status: "ok".to_string(),
                detail: "4 endpoints".to_string(),
                timestamp_unix: 1_700_000_000,
            },
        )
        .unwrap();
        append_checkpoint(
            &ws,
            &CheckpointEntry {
                step: "generate".to_string(),
                status: "ok".to_string(),
                detail: "8 files".to_string(),
                timestamp_unix: 1_700_000_010,
            },
        )
        .unwrap();
        let loaded = load_checkpoints(&ws).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].step, "synthesize");
        assert_eq!(loaded[1].step, "generate");

        let _ = fs::remove_dir_all(&ws);
    }

    #[cfg(unix)]
    #[test]
    fn score_binary_probes_mock_cli_and_detects_failures() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_ws("scorer");
        let ws = dir.join("ws");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();
        let clispec_raw = fs::read_to_string(ws.join("specs/clispec.v0.3.json")).unwrap();
        let clispec_file = dir.join("schema.json");
        fs::write(&clispec_file, &clispec_raw).unwrap();

        // Build a compliant mock binary script.
        let good_bin = dir.join("mock-cli");
        let good_script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"--help\" ]; then echo \"Usage: mock-cli [schema|completions]\"; exit 0; fi\n\
             if [ \"$1\" = \"schema\" ]; then cat \"{}\"; exit 0; fi\n\
             if [ \"$1\" = \"-o\" ] && [ \"$2\" = \"text\" ] && [ \"$3\" = \"schema\" ]; then echo \"schema text ok\"; exit 0; fi\n\
             if [ \"$1\" = \"completions\" ] && [ \"$2\" = \"bash\" ]; then echo \"complete -W schema mock-cli\"; exit 0; fi\n\
             if [ \"$1\" = \"-o\" ] && [ \"$2\" = \"json\" ] && [ \"$3\" = \"completions\" ]; then echo \"complete -W schema mock-cli\"; exit 0; fi\n\
             if [ \"$1\" = \"-o\" ] && [ \"$2\" = \"json\" ]; then echo '{{\"error\":{{\"kind\":\"usage\",\"message\":\"unknown command\",\"exit_code\":2}}}}' >&2; exit 2; fi\n\
             exit 2\n",
            clispec_file.display()
        );
        fs::write(&good_bin, good_script).unwrap();
        fs::set_permissions(&good_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let card = score_binary(&good_bin).unwrap();
        assert!(card.passed, "expected compliant mock binary to pass: {:#?}", card);
        assert_eq!(card.static_score, 100);
        assert_eq!(card.runtime_score, 100);
        assert_eq!(card.overall_score, 100);
        assert!(card.probes.len() >= 4);

        // Build a broken mock binary that emits ANSI escapes in `-o text` and bad error envelope.
        let bad_bin = dir.join("bad-cli");
        let bad_script = "#!/bin/sh\n\
            if [ \"$1\" = \"--help\" ]; then echo \"no subcommands here\"; exit 0; fi\n\
            if [ \"$1\" = \"-o\" ] && [ \"$2\" = \"text\" ]; then printf '\\033[31mred\\033[0m\\n'; exit 0; fi\n\
            echo 'not json' >&2; exit 1\n";
        fs::write(&bad_bin, bad_script).unwrap();
        fs::set_permissions(&bad_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let bad_card = score_binary(&bad_bin).unwrap();
        assert!(!bad_card.passed);
        assert_eq!(bad_card.runtime_score, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refine_rules_waive_setup_skill_eval_plugins_drift_dist_and_pcap() {
        let dir = temp_ws("r5r6");
        let ws = dir.join("ws");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();

        // 1. Rules add & list.
        let added_rule = add_workspace_rule(&ws, "Always include X-Client-Version header").unwrap();
        assert!(added_rule.id.starts_with("rule_"));
        let rules = list_workspace_rules(&ws).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].text, "Always include X-Client-Version header");

        // 2. Waive pending obligation.
        let waived = waive_workspace_obligation(
            &ws,
            "unk_rate_limit",
            "Verified 429 Retry-After offline in chaos suite",
        )
        .unwrap();
        assert_eq!(waived.status, "waived");
        assert!(workspace_obligations(&ws).unwrap().all_satisfied);

        // 3. Refine workspace with new OpenAPI JSON adding `/v1/projects`.
        let extra_openapi = dir.join("extra-openapi.json");
        fs::write(
            &extra_openapi,
            r#"{
              "openapi": "3.0.3",
              "info": { "title": "Acme Extra", "version": "1.0.0" },
              "servers": [{ "url": "https://api.acme-todos.example" }],
              "paths": {
                "/v1/projects": {
                  "get": { "summary": "List projects" }
                }
              }
            }"#,
        )
        .unwrap();
        let refine_rep = refine_workspace(&ws, &extra_openapi, PolicyMode::CleanRoom).unwrap();
        assert_eq!(refine_rep.added_endpoints, vec!["projects list".to_string()]);
        assert_eq!(refine_rep.rules_preserved, 1);
        assert!(refine_rep.task_md_path.is_file());
        assert!(!load_checkpoints(&ws).unwrap().is_empty());

        // 4. Generate CLI + SKILL.md, then run offline skill eval.
        let artifacts = generate_for_workspace(&ws).unwrap();
        let eval = run_workspace_skill_eval(&ws).unwrap();
        assert!(eval.passed, "skill eval failed: {:#?}", eval);
        assert_eq!(eval.pass_rate_pct, 100);
        assert!(eval.skill_words <= 200);
        assert!(eval.skill_tokens <= 450);

        // 5. Cross-agent skill setup (dry-run + real apply across all 6 clients).
        let skill_dir = artifacts.skill_path.parent().unwrap();
        let dest_root = dir.join("agent-home");
        let dry = setup_agent_skill(skill_dir, &dest_root, &[], true).unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.actions.len(), 6);
        assert!(dry.actions.iter().all(|a| !a.applied));
        assert!(!dest_root.exists());

        let applied = setup_agent_skill(skill_dir, &dest_root, &[], false).unwrap();
        assert!(!applied.dry_run);
        assert_eq!(applied.actions.len(), 6);
        assert!(applied.actions.iter().all(|a| a.applied));
        assert!(dest_root.join(".claude/skills/acme-todo/SKILL.md").is_file());
        assert!(dest_root.join(".claude/skills/acme-todo/references/workflows.md").is_file());
        assert!(dest_root.join(".agents/skills/acme-todo/SKILL.md").is_file());
        assert!(dest_root.join(".gemini/skills/acme-todo/SKILL.md").is_file());
        assert!(dest_root.join(".opencode/skills/acme-todo/SKILL.md").is_file());
        assert!(dest_root.join(".cursor/rules/acme-todo.mdc").is_file());
        assert!(dest_root.join("skills/acme-todo/SKILL.md").is_file());

        // 6. Plugins registry + SHA-256 verification.
        let wasm_file = ws.join("plugins/decoder.wasm");
        atomic_write_checked(&wasm_file, b"\0asm\x01\0\0\0", false).unwrap();
        let good_sha = cli_anything_evidence::sha256_hex(b"\0asm\x01\0\0\0");
        let mut cfg_toml = fs::read_to_string(ws.join("cli-anything.toml")).unwrap();
        cfg_toml.push_str(&format!(
            "\n[[plugins.mcp]]\nid = \"helper-mcp\"\ncommand = \"npx helper-mcp\"\n\n\
             [[plugins.wasm]]\nid = \"proto-dec\"\npath = \"plugins/decoder.wasm\"\nsha256 = \"{good_sha}\"\n\n\
             [[plugins.wasm]]\nid = \"bad-sha\"\npath = \"plugins/decoder.wasm\"\nsha256 = \"0000\"\n"
        ));
        atomic_write_checked(&ws.join("cli-anything.toml"), cfg_toml.as_bytes(), false).unwrap();
        let plugins_rep = list_workspace_plugins(&ws).unwrap();
        assert_eq!(plugins_rep.api_version, "cli-anything:plugin@0.1.0");
        assert_eq!(plugins_rep.plugins.len(), 3);
        assert!(plugins_rep.plugins.iter().all(|p| p.consent));
        assert!(plugins_rep.plugins.iter().find(|p| p.id == "proto-dec").unwrap().verified);
        assert!(!plugins_rep.plugins.iter().find(|p| p.id == "bad-sha").unwrap().verified);

        // 7. Workspace drift (matched + candidate divergence) & reports/drift-report.md.
        let drift_ok = run_workspace_drift(&ws, None).unwrap();
        assert!(!drift_ok.has_drift);
        assert!(ws.join("reports/drift-report.md").is_file());

        // 8. Workspace dist artifacts.
        let dist = generate_workspace_dist(&ws).unwrap();
        assert_eq!(dist.files_written.len(), 5);
        assert!(ws.join("dist/release.yml").is_file());
        assert!(ws.join("dist/sbom.cdx.json").is_file());
        assert!(ws.join("dist/registry-entry.json").is_file());

        // 9. PCAP import to workspace.
        let pcap_bytes = cli_anything_wire::build_synthetic_pcap_for_http(
            b"GET /v1/widgets HTTP/1.1\r\nHost: api.widgets.example\r\nAccept: application/json\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{\"items\":[{\"id\":\"w_1\"}]}",
        );
        let pcap_path = dir.join("widgets.pcap");
        fs::write(&pcap_path, &pcap_bytes).unwrap();
        let pcap_ws = dir.join("pcap-ws");
        let pcap_res = import_pcap_to_workspace(&pcap_path, "widgets-cli", &pcap_ws).unwrap();
        assert_eq!(pcap_res.cli_name, "widgets-cli");
        assert_eq!(pcap_res.endpoints, 1);
        assert_eq!(pcap_res.cassettes_written, 1);
        assert_eq!(pcap_res.clispec_score, 100);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn workspace_shadow_compares_readonly_exchanges_across_two_servers() {
        let dir = temp_ws("shadow");
        let ws = dir.join("ws");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();

        let (_file, exchanges) = replay_verify::load_workspace_cassette(&ws).unwrap();
        let readonly: Vec<_> = exchanges
            .into_iter()
            .filter(|e| e.request.method.eq_ignore_ascii_case("GET"))
            .collect();
        assert!(!readonly.is_empty());

        let primary = cli_anything_wire::ReplayServer::new(readonly.clone())
            .start()
            .unwrap();
        let candidate = cli_anything_wire::ReplayServer::new(readonly)
            .start()
            .unwrap();

        let report =
            run_workspace_shadow(&ws, &primary.base_url(), &candidate.base_url()).unwrap();
        assert_eq!(report.total_compared, report.matched);
        assert!(report.mismatches.is_empty());

        primary.shutdown();
        candidate.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refine_with_agent_runs_bounded_rounds_checks_gates_and_logs_checkpoints() {
        let dir = temp_ws("refine_agent");
        let ws = dir.join("ws");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();
        generate_for_workspace(&ws).unwrap();

        // Validation: max_rounds == 0 is rejected.
        let zero_err = refine_with_agent(&ws, "true", 0).unwrap_err();
        assert_eq!(zero_err.kind, ErrorKind::Usage);

        // Passing workspace stops early on round 1, creates TASK.md, and logs checkpoint.
        assert!(!ws.join("TASK.md").exists());
        let ok_res = refine_with_agent(
            &ws,
            "printf 'ws=%s task=%s' \"$CLI_ANYTHING_WORKSPACE\" \"$CLI_ANYTHING_TASK_MD\"",
            15,
        )
        .unwrap();
        assert_eq!(ok_res.rounds_run, 1);
        assert_eq!(ok_res.max_rounds, 10);
        assert!(ok_res.passed);
        assert!(ok_res.gate_report.passed);
        assert_eq!(ok_res.transcript.len(), 1);
        assert!(ok_res.transcript[0].contains("TASK.md"));
        assert!(ws.join("TASK.md").is_file());

        let cps = load_checkpoints(&ws).unwrap();
        assert_eq!(cps.len(), 1);
        assert_eq!(cps[0].step, "refine_agent_round_1");
        assert_eq!(cps[0].status, "passed");

        // Break a gate (bloat SKILL.md) and verify loop runs exactly max_rounds=2 and fails cleanly.
        let skill_path = ws.join("generated/skills/acme-todo/SKILL.md");
        let bloated = format!(
            "---\nname: acme-todo\ndescription: Short.\n---\n\n# acme-todo\n\n{}\n",
            "word ".repeat(240)
        );
        fs::write(&skill_path, bloated).unwrap();

        let fail_res = refine_with_agent(&ws, "echo fixing", 2).unwrap();
        assert_eq!(fail_res.rounds_run, 2);
        assert_eq!(fail_res.max_rounds, 2);
        assert!(!fail_res.passed);
        assert!(!fail_res.gate_report.passed);
        assert_eq!(fail_res.transcript.len(), 2);

        let cps_after = load_checkpoints(&ws).unwrap();
        assert_eq!(cps_after.len(), 3);
        assert_eq!(cps_after[2].status, "failed");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_cdp_log_to_workspace_scrubs_secrets_and_synthesizes() {
        let dir = temp_ws("cdp_import");
        let cdp_path = dir.join("session.cdp.ndjson");
        let ndjson = concat!(
            r#"{"method":"Network.requestWillBeSent","params":{"requestId":"r1","timestamp":1.0,"wallTime":1700000001.0,"request":{"url":"https://api.notes.example/v1/notes?api_key=sk_live_secret_999","method":"GET","headers":{"Authorization":"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig999999","Accept":"application/json"}}}}"#,
            "\n",
            r#"{"method":"Network.responseReceived","params":{"requestId":"r1","timestamp":1.1,"response":{"url":"https://api.notes.example/v1/notes","status":200,"protocol":"h2","mimeType":"application/json","headers":{"Content-Type":"application/json"},"body":"{\"items\":[{\"id\":\"n_1\",\"title\":\"hello\"}]}"}}}"#,
            "\n"
        );
        fs::write(&cdp_path, ndjson).unwrap();

        let ws = dir.join("cdp-ws");
        let res = import_cdp_log_to_workspace(&cdp_path, "notes-cli", &ws).unwrap();
        assert_eq!(res.cli_name, "notes-cli");
        assert_eq!(res.endpoints, 1);
        assert_eq!(res.cassettes_written, 1);
        assert!(res.redactions >= 1);
        assert_eq!(res.clispec_score, 100);

        let cassette_txt = fs::read_to_string(ws.join("cassettes/captured.cassette.jsonl")).unwrap();
        assert!(!cassette_txt.contains("sk_live_secret_999"));
        assert!(cli_anything_wire::scan_for_unredacted_secrets(&cassette_txt).is_empty());

        let replay = replay_workspace_cassettes(&ws).unwrap();
        assert!(replay.passed, "CDP cassette replay failed: {:#?}", replay.diff.findings);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn capture_proxy_session_records_live_traffic_and_synthesizes_workspace() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::thread;
        use std::time::Duration;

        let dir = temp_ws("proxy_session");

        // Tiny local upstream server.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_thread = thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream_listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let body = r#"{"items":[{"id":"item_1","name":"widget"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        // Pick a free loopback port for the capture proxy.
        let port_probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = port_probe.local_addr().unwrap();
        drop(port_probe);

        let client_addr = proxy_addr;
        let client_thread = thread::spawn(move || {
            for _ in 0..100 {
                if let Ok(mut stream) = TcpStream::connect(client_addr) {
                    let req = "GET /v1/items HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n\r\n";
                    let _ = stream.write_all(req.as_bytes());
                    let _ = stream.flush();
                    let mut resp = Vec::new();
                    let _ = stream.read_to_end(&mut resp);
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });

        let ws = dir.join("proxy-ws");
        let res = capture_proxy_session(
            &format!("http://{upstream_addr}"),
            &proxy_addr.to_string(),
            1,
            "items-cli",
            &ws,
        )
        .unwrap();

        let _ = client_thread.join();
        let _ = upstream_thread.join();

        assert_eq!(res.cli_name, "items-cli");
        assert_eq!(res.endpoints, 1);
        assert_eq!(res.cassettes_written, 1);
        assert_eq!(res.clispec_score, 100);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_workspace_chaos_verifies_faults_and_normal_parity() {
        let dir = temp_ws("chaos");
        let ws = dir.join("ws");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();

        let chaos_report = replay_workspace_chaos(&ws).unwrap();
        assert!(
            chaos_report.passed,
            "expected chaos matrix + normal replay to pass, findings: {:?}",
            chaos_report.diff.findings
        );
        assert_eq!(chaos_report.exchanges_replayed, 4);
        assert_eq!(chaos_report.status_matches, 4);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_workspace_plugins_checks_magic_sha256_and_consent() {
        let dir = temp_ws("plugins_verify");
        let ws = dir.join("ws");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();

        // Valid WASM + valid MCP -> passes.
        let good_wasm_bytes = b"\0asm\x01\0\0\0";
        let good_sha = cli_anything_evidence::sha256_hex(good_wasm_bytes);
        atomic_write_checked(&ws.join("plugins/good.wasm"), good_wasm_bytes, false).unwrap();

        let base_cfg = fs::read_to_string(ws.join("cli-anything.toml")).unwrap();
        let good_cfg = format!(
            "{base_cfg}\n[[plugins.mcp]]\nid = \"mcp-ok\"\ncommand = \"npx helper\"\nconsent = true\n\n\
             [[plugins.wasm]]\nid = \"wasm-ok\"\npath = \"plugins/good.wasm\"\nsha256 = \"{good_sha}\"\nconsent = true\n"
        );
        atomic_write_checked(&ws.join("cli-anything.toml"), good_cfg.as_bytes(), false).unwrap();

        let ok_rep = verify_workspace_plugins(&ws).unwrap();
        assert!(ok_rep.passed, "expected plugins to pass: {:?}", ok_rep.findings);
        assert_eq!(ok_rep.verified_count, 2);
        assert_eq!(ok_rep.failed_count, 0);
        assert!(ok_rep.findings.is_empty());

        // Add invalid magic WASM, bad SHA-256, and consent=false -> fails with 3 findings.
        let bad_magic_bytes = b"NOTWASM!";
        let bad_magic_sha = cli_anything_evidence::sha256_hex(bad_magic_bytes);
        atomic_write_checked(&ws.join("plugins/bad.wasm"), bad_magic_bytes, false).unwrap();

        let bad_cfg = format!(
            "{good_cfg}\n[[plugins.wasm]]\nid = \"bad-magic\"\npath = \"plugins/bad.wasm\"\nsha256 = \"{bad_magic_sha}\"\n\n\
             [[plugins.wasm]]\nid = \"bad-sha\"\npath = \"plugins/good.wasm\"\nsha256 = \"deadbeef\"\n\n\
             [[plugins.mcp]]\nid = \"no-consent\"\ncommand = \"npx rogue\"\nconsent = false\n"
        );
        atomic_write_checked(&ws.join("cli-anything.toml"), bad_cfg.as_bytes(), false).unwrap();

        let bad_rep = verify_workspace_plugins(&ws).unwrap();
        assert!(!bad_rep.passed);
        assert_eq!(bad_rep.verified_count, 2);
        assert_eq!(bad_rep.failed_count, 3);
        assert!(bad_rep.findings.iter().any(|f| f.contains("bad-magic") && f.contains("magic")));
        assert!(bad_rep.findings.iter().any(|f| f.contains("bad-sha") && f.contains("SHA-256")));
        assert!(bad_rep.findings.iter().any(|f| f.contains("no-consent") && f.contains("consent")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_registry_index_generates_dist_and_sorts_deterministically() {
        let dir = temp_ws("registry_build");
        let ws_z = dir.join("ws-z");
        let ws_a = dir.join("ws-a");

        synthesize_workspace(&sample_har_path(), "zeta-cli", &ws_z, PolicyMode::CleanRoom).unwrap();
        synthesize_workspace(&sample_har_path(), "alpha-cli", &ws_a, PolicyMode::CleanRoom).unwrap();

        // Neither workspace has dist/ yet; build_registry_index generates dist on the fly.
        assert!(!ws_z.join("dist/registry-entry.json").exists());
        assert!(!ws_a.join("dist/registry-entry.json").exists());

        let out_path = dir.join("registry.json");
        let rep = build_registry_index(&[ws_z.clone(), ws_a.clone()], &out_path).unwrap();
        assert_eq!(rep.entries_count, 2);
        assert_eq!(rep.cli_names, vec!["alpha-cli".to_string(), "zeta-cli".to_string()]);
        assert_eq!(rep.output_path, out_path);
        assert!(out_path.is_file());

        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&out_path).unwrap()).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["entries_count"], 2);
        assert_eq!(parsed["entries"][0]["name"], "alpha-cli");
        assert_eq!(parsed["entries"][1]["name"], "zeta-cli");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_workspace_dev_ca_writes_cert_and_0600_key() {
        let ws = temp_ws("dev_ca");
        let cert_path = generate_workspace_dev_ca(&ws, "cli-anything-local-dev").unwrap();
        assert_eq!(cert_path, ws.join("state/dev-ca.crt"));
        assert!(cert_path.is_file());

        let key_path = ws.join("state/dev-ca.key");
        assert!(key_path.is_file());

        let cert_pem = fs::read_to_string(&cert_path).unwrap();
        let key_pem = fs::read_to_string(&key_path).unwrap();
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(key_mode, 0o600);
        }

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn capture_browser_cdp_session_rejects_invalid_name_and_scheme() {
        let ws = temp_ws("cdp_live_err");
        let bad_name =
            capture_browser_cdp_session("ws://127.0.0.1:9222/devtools/page/1", 5, 100, "../bad", &ws)
                .unwrap_err();
        assert_eq!(bad_name.kind, ErrorKind::Usage);

        let bad_scheme =
            capture_browser_cdp_session("http://127.0.0.1:9222/json", 5, 100, "good-cli", &ws)
                .unwrap_err();
        assert_eq!(bad_scheme.kind, ErrorKind::Usage);

        let _ = fs::remove_dir_all(&ws);
    }

    fn encode_rfc1951_deflate_stored(data: &[u8]) -> Vec<u8> {
        // Genuine RFC 1951 DEFLATE stream (method 8) using non-compressed blocks (BTYPE=00),
        // decompressed through flate2::read::DeflateDecoder.
        let mut out = Vec::new();
        if data.is_empty() {
            out.push(0x01); // BFINAL=1, BTYPE=00
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&(!0u16).to_le_bytes());
            return out;
        }
        let chunks: Vec<&[u8]> = data.chunks(u16::MAX as usize).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let is_last = idx + 1 == chunks.len();
            out.push(u8::from(is_last)); // BFINAL=is_last, BTYPE=00
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    fn build_engine_test_dex(strings: &[&str]) -> Vec<u8> {
        let mut dex = vec![0u8; 112];
        dex[0..8].copy_from_slice(b"dex\n039\0");
        dex[36..40].copy_from_slice(&112u32.to_le_bytes());
        dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        dex[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        dex[60..64].copy_from_slice(&112u32.to_le_bytes());
        let ids_start = dex.len();
        dex.resize(ids_start + strings.len() * 4, 0);
        for (i, s) in strings.iter().enumerate() {
            let data_off = dex.len() as u32;
            let slot = ids_start + i * 4;
            dex[slot..slot + 4].copy_from_slice(&data_off.to_le_bytes());
            let mut val = s.encode_utf16().count() as u32;
            loop {
                let mut byte = (val & 0x7f) as u8;
                val >>= 7;
                if val != 0 {
                    byte |= 0x80;
                }
                dex.push(byte);
                if val == 0 {
                    break;
                }
            }
            dex.extend_from_slice(s.as_bytes());
            dex.push(0);
        }
        let file_size = dex.len() as u32;
        dex[32..36].copy_from_slice(&file_size.to_le_bytes());
        dex
    }

    fn build_engine_test_deflate_apk(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data) in files {
            let compressed = encode_rfc1951_deflate_stored(data);
            let local_off = out.len() as u32;
            let name_bytes = name.as_bytes();
            let comp_len = compressed.len() as u32;
            let uncomp_len = data.len() as u32;

            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes()); // DEFLATE
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&compressed);

            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&8u16.to_le_bytes()); // DEFLATE
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&comp_len.to_le_bytes());
            cd.extend_from_slice(&uncomp_len.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_off = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn synthesize_and_generate_deflate_dex_apk_end_to_end() {
        let dir = temp_ws("apk_e2e");
        let apk_path = dir.join("acme-mobile.apk");
        let dex = build_engine_test_dex(&[
            "https://api.acme-mobile.example",
            "/api/v1/orders",
            "/api/v1/orders/{orderId}",
            "/graphql",
            "http://schemas.android.com/apk/res/android",
        ]);
        let apk = build_engine_test_deflate_apk(&[
            ("AndroidManifest.xml", b"<manifest package=\"com.acme.mobile\"/>"),
            (
                "res/xml/network_security_config.xml",
                b"<network-security-config><base-config/></network-security-config>",
            ),
            ("classes.dex", &dex),
        ]);
        fs::write(&apk_path, &apk).unwrap();

        let ws = dir.join("ws");

        // CleanRoom must refuse .apk synthesis
        let denied =
            synthesize_workspace(&apk_path, "acme-mobile", &ws, PolicyMode::CleanRoom).unwrap_err();
        assert_eq!(denied.kind, ErrorKind::PolicyDenied);

        // AuthorizedDeep synthesizes full workspace
        let res =
            synthesize_workspace(&apk_path, "acme-mobile", &ws, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(res.cli_name, "acme-mobile");
        assert_eq!(res.endpoints, 3);
        assert_eq!(res.cassettes_written, 0);
        assert_eq!(res.clispec_score, 100);
        assert!(res.unknowns >= 1);

        for rel in [
            "cli-anything.toml",
            "specs/target-ir.json",
            "specs/clispec.v0.3.json",
            "evidence/ledger.jsonl",
            "obligations.toml",
            "cassettes/cases.json",
        ] {
            assert!(ws.join(rel).is_file(), "expected {rel} to exist");
        }

        let clispec_path = ws.join("specs/clispec.v0.3.json");
        let conf = score_clispec_file(&clispec_path).unwrap();
        assert!(conf.valid, "clispec findings: {:#?}", conf.findings);
        assert_eq!(conf.score, 100);
        assert_eq!(conf.error_count, 0);
        assert_eq!(conf.warning_count, 0);

        // Generate CLI + SKILL.md and confirm SKILL.md passes lint_skill
        let artifacts = generate_for_workspace(&ws).unwrap();
        assert!(artifacts.skill_path.is_file());
        let lint = lint_skill_file(&artifacts.skill_path, Some(&clispec_path), None, None).unwrap();
        assert!(lint.passed, "SKILL.md lint findings: {:#?}", lint.findings);

        let _ = fs::remove_dir_all(&dir);
    }
}
