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
pub mod tools;
pub mod workspace;

pub use cli_anything_codegen::{DistArtifacts, GeneratedArtifacts, SkillBudget, SkillLintReport};
pub use cli_anything_inspect::{FusionConflict, InspectionSummary};
pub use cli_anything_wire::{
    DriftEntry, DriftKind, DriftReport, ShadowMismatch, ShadowReport, WireDiffReport,
};
pub use diagnostics::{DoctorCheck, DoctorReport, FullSelftestReport, doctor_report, run_full_selftest};
pub use gate::{GateCheckResult, GateReport, run_workspace_gate};
pub use plugins::{PluginEntry, PluginsReport, list_workspace_plugins};
pub use refine::{
    RefineReport, RuleEntry, add_workspace_rule, list_workspace_rules, refine_workspace,
    waive_workspace_obligation,
};
pub use replay_verify::{ReplayVerificationReport, replay_workspace_cassettes};
pub use safefile::{
    CheckpointEntry, WorkspaceLock, acquire_workspace_lock, append_checkpoint,
    atomic_write_checked, load_checkpoints,
};
pub use scorer::{BinaryScorecard, RuntimeProbeResult, score_binary};
pub use setup::{SetupAction, SetupReport, setup_agent_skill};
pub use skill_eval::{SkillEvalCaseResult, SkillEvalReport, run_workspace_skill_eval};
pub use tools::{ToolMeta, all_tools, find_tool, tools_for_families};
pub use workspace::{
    ObligationItem, ObligationsReport, SynthesizeResult, WorkspaceConfig, generate_for_workspace,
    import_pcap_to_workspace, synthesize_workspace, workspace_obligations,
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
}
