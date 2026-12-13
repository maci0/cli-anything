#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 3: Unified `ToolMeta` registry, `.cli-anything` workspace synthesis & atomic
//! persistence, deterministic 5-gate verifier, obligations tracking, offline TCP cassette
//! replay verification, environment `doctor`, and full planted-mutation `selftest`.

pub mod diagnostics;
pub mod gate;
pub mod replay_verify;
pub mod tools;
pub mod workspace;

pub use cli_anything_codegen::{GeneratedArtifacts, SkillBudget, SkillLintReport};
pub use cli_anything_inspect::InspectionSummary;
pub use cli_anything_wire::WireDiffReport;
pub use diagnostics::{DoctorCheck, DoctorReport, FullSelftestReport, doctor_report, run_full_selftest};
pub use gate::{GateCheckResult, GateReport, run_workspace_gate};
pub use replay_verify::{ReplayVerificationReport, replay_workspace_cassettes};
pub use tools::{ToolMeta, all_tools, find_tool, tools_for_families};
pub use workspace::{
    ObligationItem, ObligationsReport, SynthesizeResult, WorkspaceConfig, generate_for_workspace,
    synthesize_workspace, workspace_obligations,
};

use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::{CliSpecDocument, ConformanceReport, PolicyMode, validate_clispec};
use cli_anything_wire::{NormalizerConfig, diff_exchanges, load_cassette_jsonl};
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
}
