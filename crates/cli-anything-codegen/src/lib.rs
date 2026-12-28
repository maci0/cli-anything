#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 2: Deterministic Rust CLI compiler (`clig` + `clispec` v0.3), companion spec emitter
//! (`usage.kdl`, `opencli.json`), minimal-token Agent `SKILL.md` compiler, `SKL001`–`SKL012`
//! budget/accuracy linter, and distribution/release/SBOM emitters.
//!
//! Pure deterministic Rust — zero LLM calls, zero `unsafe` code.

mod codegen;
mod dist;
mod skill;

use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::{TargetSpec, render_enriched_specs_from_target};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub use codegen::{enrich_clispec, enrich_clispec_in_place};
pub use dist::{DistArtifacts, generate_dist_artifacts};
pub use skill::{
    SkillBudget, SkillLintFinding, SkillLintReport, lint_skill, lint_skill_against_clispec,
    render_minimal_skill, render_workflows_reference,
};

/// Paths and inventory of all artifacts emitted by [`generate_workspace_artifacts`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedArtifacts {
    pub cli_dir: PathBuf,
    pub skill_path: PathBuf,
    pub clispec_path: PathBuf,
    pub usage_path: PathBuf,
    pub opencli_path: PathBuf,
    pub files_written: Vec<String>,
}

/// Deterministically generates specs (`clispec.v0.3.json`, `usage.kdl`, `opencli.json`),
/// a standalone compilable `clig` + `clispec` v0.3 Rust CLI crate under `generated/`,
/// conformance tests, and a budget-verified minimal `SKILL.md` + `references/workflows.md`.
pub fn generate_workspace_artifacts(
    target: &TargetSpec,
    out_root: &Path,
) -> Result<GeneratedArtifacts, ToolError> {
    validate_cli_name(&target.cli_name)?;

    let mut specs = render_enriched_specs_from_target(target);

    let cargo_toml = codegen::render_generated_cargo_toml(target);
    let main_rs_head = codegen::render_generated_main_rs_head_with_json(target, &specs.clispec_json);
    let conformance_rs = codegen::render_generated_conformance_test(target);
    let skill_md = skill::render_minimal_skill_for_target(target);
    let workflows_md = render_workflows_reference(target);

    specs.clispec_json.push('\n');
    specs.opencli_json.push('\n');
    let clispec_json = specs.clispec_json;
    let usage_kdl = specs.usage_kdl;
    let opencli_json = specs.opencli_json;

    let specs_dir = out_root.join("specs");
    let cli_dir = out_root.join("generated");
    let src_dir = cli_dir.join("src");
    let tests_dir = cli_dir.join("tests");
    let skill_dir = cli_dir.join("skills").join(&target.cli_name);
    let refs_dir = skill_dir.join("references");

    for dir in [&specs_dir, &src_dir, &tests_dir, &refs_dir] {
        if !dir.is_dir() {
            std::fs::create_dir_all(dir).map_err(|e| {
                ToolError::new(
                    ErrorKind::Internal,
                    format!("failed to create directory '{}': {e}", dir.display()),
                )
            })?;
        }
    }

    let clispec_path = specs_dir.join("clispec.v0.3.json");
    let usage_path = specs_dir.join("usage.kdl");
    let opencli_path = specs_dir.join("opencli.json");
    let cargo_path = cli_dir.join("Cargo.toml");
    let main_path = src_dir.join("main.rs");
    let conformance_path = tests_dir.join("conformance.rs");
    let skill_path = skill_dir.join("SKILL.md");
    let workflows_path = refs_dir.join("workflows.md");

    let mut files_written = Vec::with_capacity(8);

    write_artifact_ready(&clispec_path, &clispec_json, out_root, &mut files_written)?;
    write_artifact_ready(&usage_path, &usage_kdl, out_root, &mut files_written)?;
    write_artifact_ready(&opencli_path, &opencli_json, out_root, &mut files_written)?;
    write_artifact_ready(&cargo_path, &cargo_toml, out_root, &mut files_written)?;
    write_artifact_parts_ready(
        &main_path,
        &[main_rs_head.as_bytes(), codegen::GENERATED_RUNTIME_RS.as_bytes()],
        out_root,
        &mut files_written,
    )?;
    write_artifact_ready(&conformance_path, &conformance_rs, out_root, &mut files_written)?;
    write_artifact_ready(&skill_path, &skill_md, out_root, &mut files_written)?;
    write_artifact_ready(&workflows_path, &workflows_md, out_root, &mut files_written)?;

    Ok(GeneratedArtifacts {
        cli_dir,
        skill_path,
        clispec_path,
        usage_path,
        opencli_path,
        files_written,
    })
}

pub(crate) fn validate_cli_name(name: &str) -> Result<(), ToolError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed != name
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("invalid cli_name '{name}': must be a safe single path segment"),
        ));
    }
    Ok(())
}

pub(crate) fn write_artifact(
    path: &Path,
    content: &str,
    out_root: &Path,
    files_written: &mut Vec<String>,
) -> Result<(), ToolError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            ToolError::new(
                ErrorKind::Internal,
                format!("failed to create directory '{}': {e}", parent.display()),
            )
        })?;
    }
    write_artifact_ready(path, content, out_root, files_written)
}

fn write_artifact_ready(
    path: &Path,
    content: &str,
    out_root: &Path,
    files_written: &mut Vec<String>,
) -> Result<(), ToolError> {
    write_artifact_parts_ready(path, &[content.as_bytes()], out_root, files_written)
}

fn write_artifact_parts_ready(
    path: &Path,
    parts: &[&[u8]],
    out_root: &Path,
    files_written: &mut Vec<String>,
) -> Result<(), ToolError> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static ARTIFACT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ToolError::new(
                ErrorKind::Internal,
                format!("refusing to overwrite symlink '{}'", path.display()),
            ));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(ToolError::new(
                ErrorKind::Internal,
                format!(
                    "refusing to overwrite non-regular file '{}'",
                    path.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(ToolError::new(
                ErrorKind::Internal,
                format!("failed to stat '{}': {e}", path.display()),
            ));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let pid = std::process::id();
    let seq = ARTIFACT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}");
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    let mut file = opts.open(&tmp_path).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to create temp file '{}': {e}", tmp_path.display()),
        )
    })?;

    let write_res = (|| -> std::io::Result<()> {
        for part in parts {
            file.write_all(part)?;
        }
        file.flush()
    })();
    if let Err(e) = write_res {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ToolError::new(
            ErrorKind::Internal,
            format!("failed to write '{}': {e}", path.display()),
        ));
    }
    drop(file);

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ToolError::new(
            ErrorKind::Internal,
            format!("failed to rename temp file into '{}': {e}", path.display()),
        ));
    }

    let rel = path
        .strip_prefix(out_root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    files_written.push(rel);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cli_anything_evidence::{EvidenceId, ResidualUnknown};
    use cli_anything_ir::{
        AuthFlow, Cardinality, CliSpecDocument, Effects, EndpointSpec, FieldType, OutputField,
        OutputKind, PaginationSpec, PaginationStyle, ParamLocation, ParamSpec, PolicyMode,
        Severity, TargetKind, TargetSpec, compile_target_to_clispec, render_clispec_json_pretty,
        render_opencli_json_pretty, render_usage_kdl, validate_clispec,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_out_dir(label: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cli_anything_codegen_{label}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_todo_target() -> TargetSpec {
        let ev = EvidenceId::from_material("har_capture", "sample.har#0", b"todos");
        TargetSpec {
            schema_version: 1,
            cli_name: "acme-todos".to_string(),
            version: "0.1.0".to_string(),
            description: "Wire-faithful CLI for Acme Todos API".to_string(),
            kind: TargetKind::Web,
            policy: PolicyMode::CleanRoom,
            base_url: "https://api.acme-todos.example".to_string(),
            extra_origins: Vec::new(),
            auth: AuthFlow::BearerToken {
                env_var: "ACME_TODOS_TOKEN".to_string(),
                refresh_url: None,
            },
            auth_alternatives: Vec::new(),
            endpoints: vec![
                EndpointSpec {
                    command_path: "todos list".to_string(),
                    description: "List todos from /v1/todos".to_string(),
                    method: "GET".to_string(),
                    path_template: "/v1/todos".to_string(),
                    effects: Effects::ReadOnly,
                    output_kind: OutputKind::Data,
                    cardinality: Some(Cardinality::Unbounded),
                    pagination: Some(PaginationSpec {
                        style: PaginationStyle::Cursor,
                        cursor_field: Some("next_cursor".to_string()),
                        cursor_arg: Some("--cursor".to_string()),
                        offset_arg: None,
                        limit_arg: Some("--limit".to_string()),
                    }),
                    destructive: false,
                    idempotency_header: None,
                    static_headers: vec![
                        ("Accept".to_string(), "application/json".to_string()),
                        ("X-Client-Version".to_string(), "2.4.1".to_string()),
                    ],
                    params: vec![
                        ParamSpec {
                            default: None,
                            name: "limit".to_string(),
                            cli_flag: "--limit".to_string(),
                            location: ParamLocation::Query,
                            param_type: "integer".to_string(),
                            required: false,
                            description: Some("Page size".to_string()),
                        },
                        ParamSpec {
                            default: None,
                            name: "cursor".to_string(),
                            cli_flag: "--cursor".to_string(),
                            location: ParamLocation::Query,
                            param_type: "string".to_string(),
                            required: false,
                            description: Some("Cursor token".to_string()),
                        },
                    ],
                    output_fields: vec![
                        OutputField {
                            name: "id".to_string(),
                            field_type: FieldType::String,
                            nullable: false,
                            enum_values: Vec::new(),
                            items: None,
                            fields: None,
                        },
                        OutputField {
                            name: "title".to_string(),
                            field_type: FieldType::String,
                            nullable: false,
                            enum_values: Vec::new(),
                            items: None,
                            fields: None,
                        },
                        OutputField {
                            name: "done".to_string(),
                            field_type: FieldType::Boolean,
                            nullable: false,
                            enum_values: Vec::new(),
                            items: None,
                            fields: None,
                        },
                    ],
                    media_type: None,
                    evidence_ids: vec![ev.clone()],
                },
                EndpointSpec {
                    command_path: "todos get".to_string(),
                    description: "Fetch single todo from /v1/todos/{todo_id}".to_string(),
                    method: "GET".to_string(),
                    path_template: "/v1/todos/{todo_id}".to_string(),
                    effects: Effects::ReadOnly,
                    output_kind: OutputKind::Data,
                    cardinality: Some(Cardinality::Single),
                    pagination: None,
                    destructive: false,
                    idempotency_header: None,
                    static_headers: vec![("Accept".to_string(), "application/json".to_string())],
                    params: vec![ParamSpec {
                        default: None,
                        name: "todo_id".to_string(),
                        cli_flag: "--todo-id".to_string(),
                        location: ParamLocation::Path,
                        param_type: "string".to_string(),
                        required: true,
                        description: Some("Todo identifier".to_string()),
                    }],
                    output_fields: vec![OutputField {
                        name: "id".to_string(),
                        field_type: FieldType::String,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: None,
                        fields: None,
                    }],
                    media_type: None,
                    evidence_ids: vec![ev.clone()],
                },
                EndpointSpec {
                    command_path: "todos create".to_string(),
                    description: "Create todo via /v1/todos".to_string(),
                    method: "POST".to_string(),
                    path_template: "/v1/todos".to_string(),
                    effects: Effects::NonIdempotent,
                    output_kind: OutputKind::Data,
                    cardinality: Some(Cardinality::Single),
                    pagination: None,
                    destructive: false,
                    idempotency_header: Some("Idempotency-Key".to_string()),
                    static_headers: vec![
                        ("Accept".to_string(), "application/json".to_string()),
                        ("Content-Type".to_string(), "application/json".to_string()),
                        ("X-Client-Version".to_string(), "2.4.1".to_string()),
                    ],
                    params: vec![
                        ParamSpec {
                            default: None,
                            name: "title".to_string(),
                            cli_flag: "--title".to_string(),
                            location: ParamLocation::Body,
                            param_type: "string".to_string(),
                            required: true,
                            description: Some("Todo title".to_string()),
                        },
                        ParamSpec {
                            default: None,
                            name: "priority".to_string(),
                            cli_flag: "--priority".to_string(),
                            location: ParamLocation::Body,
                            param_type: "integer".to_string(),
                            required: true,
                            description: Some("Todo priority".to_string()),
                        },
                    ],
                    output_fields: vec![OutputField {
                        name: "id".to_string(),
                        field_type: FieldType::String,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: None,
                        fields: None,
                    }],
                    media_type: None,
                    evidence_ids: vec![ev.clone()],
                },
                EndpointSpec {
                    command_path: "todos delete".to_string(),
                    description: "Delete todo via /v1/todos/{todo_id}".to_string(),
                    method: "DELETE".to_string(),
                    path_template: "/v1/todos/{todo_id}".to_string(),
                    effects: Effects::Idempotent,
                    output_kind: OutputKind::Data,
                    cardinality: Some(Cardinality::Single),
                    pagination: None,
                    destructive: true,
                    idempotency_header: None,
                    static_headers: vec![("Accept".to_string(), "application/json".to_string())],
                    params: vec![ParamSpec {
                        default: None,
                        name: "todo_id".to_string(),
                        cli_flag: "--todo-id".to_string(),
                        location: ParamLocation::Path,
                        param_type: "string".to_string(),
                        required: true,
                        description: Some("Todo identifier".to_string()),
                    }],
                    output_fields: vec![OutputField {
                        name: "deleted".to_string(),
                        field_type: FieldType::Boolean,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: None,
                        fields: None,
                    }],
                    media_type: None,
                    evidence_ids: vec![ev],
                },
            ],
            unknowns: vec![ResidualUnknown {
                id: "unk_rate_limit".to_string(),
                kind: "rate_limit_headers".to_string(),
                question: "Exact 429 Retry-After header format unverified.".to_string(),
                suggested_action: "Run chaos replay with HTTP 429.".to_string(),
                resolved: false,
            }],
        }
    }

    #[test]
    fn generate_workspace_artifacts_writes_valid_specs_code_and_zero_warning_skill() {
        let target = sample_todo_target();
        let out_dir = temp_out_dir("full_ws");
        let artifacts = generate_workspace_artifacts(&target, &out_dir).unwrap();

        assert_eq!(artifacts.files_written.len(), 8);
        assert!(artifacts.clispec_path.exists());
        assert!(artifacts.usage_path.exists());
        assert!(artifacts.opencli_path.exists());
        assert!(artifacts.skill_path.exists());
        assert!(artifacts.cli_dir.join("Cargo.toml").exists());
        assert!(artifacts.cli_dir.join("src/main.rs").exists());
        assert!(artifacts.cli_dir.join("tests/conformance.rs").exists());
        assert!(
            artifacts
                .cli_dir
                .join("skills/acme-todos/references/workflows.md")
                .exists()
        );

        // Verify clispec scores 100/100.
        let spec_raw = std::fs::read_to_string(&artifacts.clispec_path).unwrap();
        let spec: CliSpecDocument = serde_json::from_str(&spec_raw).unwrap();
        let conformance = validate_clispec(&spec);
        assert!(conformance.valid, "findings: {:?}", conformance.findings);
        assert_eq!(conformance.score, 100);

        // Verify Cargo.toml & main.rs forbid unsafe code and mark standalone workspace.
        let cargo_toml = std::fs::read_to_string(artifacts.cli_dir.join("Cargo.toml")).unwrap();
        assert!(cargo_toml.contains("[workspace]"));
        assert!(cargo_toml.contains("edition = \"2024\""));
        assert!(cargo_toml.contains("unsafe_code = \"forbid\""));
        assert!(cargo_toml.contains("preserve_order"));
        assert!(cargo_toml.contains("float_roundtrip"));

        let main_rs = std::fs::read_to_string(artifacts.cli_dir.join("src/main.rs")).unwrap();
        assert!(main_rs.contains("#![forbid(unsafe_code)]"));
        assert!(main_rs.contains("ACME_TODOS_BASE_URL"));
        assert!(main_rs.contains("ACME_TODOS_TOKEN"));
        assert!(main_rs.contains("TcpStream"));

        // Verify generated SKILL.md <= 175 words and passes lint_skill with 0 errors and 0 warnings!
        let skill_md = std::fs::read_to_string(&artifacts.skill_path).unwrap();
        let report = lint_skill(&skill_md, Some(&spec), &SkillBudget::default());
        assert!(report.passed, "skill lint failed: {:?}", report.findings);
        assert!(
            report.findings.is_empty(),
            "expected 0 errors/warnings, got: {:?}",
            report.findings
        );
        assert!(
            report.body_words <= 175,
            "generated SKILL.md exceeded 175 words: {}",
            report.body_words
        );

        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn generate_workspace_artifacts_is_byte_deterministic() {
        let target = sample_todo_target();
        let dir_a = temp_out_dir("det_a");
        let dir_b = temp_out_dir("det_b");

        let art_a = generate_workspace_artifacts(&target, &dir_a).unwrap();
        let art_b = generate_workspace_artifacts(&target, &dir_b).unwrap();
        assert_eq!(art_a.files_written, art_b.files_written);

        for rel in &art_a.files_written {
            let bytes_a = std::fs::read(dir_a.join(rel)).unwrap();
            let bytes_b = std::fs::read(dir_b.join(rel)).unwrap();
            assert_eq!(bytes_a, bytes_b, "non-deterministic output for {rel}");
        }

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn render_minimal_skill_stays_under_budget_even_with_many_endpoints() {
        let mut target = sample_todo_target();
        for i in 0..35 {
            target.endpoints.push(EndpointSpec {
                command_path: format!("res{i} list"),
                description: format!("List resource {i}"),
                method: "GET".to_string(),
                path_template: format!("/v1/res{i}"),
                effects: Effects::ReadOnly,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Unbounded),
                pagination: Some(PaginationSpec {
                    style: PaginationStyle::Offset,
                    cursor_field: None,
                    cursor_arg: None,
                    offset_arg: Some("--offset".to_string()),
                    limit_arg: Some("--limit".to_string()),
                }),
                destructive: false,
                idempotency_header: None,
                static_headers: Vec::new(),
                params: Vec::new(),
                output_fields: vec![OutputField {
                    name: "id".to_string(),
                    field_type: FieldType::String,
                    nullable: false,
                    enum_values: Vec::new(),
                    items: None,
                    fields: None,
                }],
                media_type: None,
                evidence_ids: Vec::new(),
            });
        }
        let spec = compile_target_to_clispec(&target);
        let skill_md = render_minimal_skill(&target, &spec);
        let report = lint_skill(&skill_md, Some(&spec), &SkillBudget::default());
        assert!(report.passed, "findings: {:?}", report.findings);
        assert!(report.findings.is_empty(), "findings: {:?}", report.findings);
        assert!(report.body_words <= 175, "body_words={}", report.body_words);
        assert!(
            report.estimated_tokens <= 450,
            "estimated_tokens={}",
            report.estimated_tokens
        );
    }

    #[test]
    fn repo_own_skill_md_passes_lint_skill() {
        let skill = include_str!("../../../skills/cli-anything/SKILL.md");
        let report = lint_skill(skill, None, &SkillBudget::default());
        assert!(
            report.passed,
            "repo SKILL.md failed lint_skill: {:?}",
            report.findings
        );
        assert!(
            report.findings.is_empty(),
            "repo SKILL.md had findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn lint_skill_enforces_skl001_through_skl010() {
        let target = sample_todo_target();
        let spec = compile_target_to_clispec(&target);
        let budget = SkillBudget::default();

        // SKL001: Missing frontmatter & bad kebab name
        let r1 = lint_skill("# no frontmatter\n`acme-todos schema`", Some(&spec), &budget);
        assert!(!r1.passed);
        assert!(r1.findings.iter().any(|f| f.code == "SKL001"));

        let bad_name = "---\nname: Bad_Name\ndescription: Short desc.\n---\n# acme\n`acme-todos schema`\n";
        let r1b = lint_skill(bad_name, Some(&spec), &budget);
        assert!(!r1b.passed);
        assert!(r1b.findings.iter().any(|f| f.code == "SKL001"));

        // SKL002: Description exceeds word cap
        let long_desc = "word ".repeat(70);
        let skl002 = format!(
            "---\nname: acme-todos\ndescription: {long_desc}\n---\n# acme-todos\nRun `acme-todos schema`.\n"
        );
        let r2 = lint_skill(&skl002, Some(&spec), &budget);
        assert!(!r2.passed);
        assert!(r2.findings.iter().any(|f| f.code == "SKL002"));

        // SKL003: Body exceeds word & token budget
        let bloated_body = "verbose ".repeat(220);
        let skl003 = format!(
            "---\nname: acme-todos\ndescription: Concise desc.\n---\n# acme-todos\nRun `acme-todos schema`.\n{bloated_body}\n"
        );
        let r3 = lint_skill(&skl003, Some(&spec), &budget);
        assert!(!r3.passed);
        assert!(r3.findings.iter().any(|f| f.code == "SKL003"));

        // SKL004: Boilerplate filler phrases
        let skl004 = "---\nname: acme-todos\ndescription: Concise desc.\n---\n# acme-todos\nWelcome to Acme! Please note that you can run `acme-todos schema`.\n";
        let r4 = lint_skill(skl004, Some(&spec), &budget);
        assert!(!r4.passed);
        assert!(r4.findings.iter().any(|f| f.code == "SKL004"));

        // SKL005: Missing `<cli> schema` mention
        let skl005 = "---\nname: acme-todos\ndescription: Concise desc.\n---\n# acme-todos\nRun commands with JSON output.\n";
        let r5 = lint_skill(skl005, Some(&spec), &budget);
        assert!(!r5.passed);
        assert!(r5.findings.iter().any(|f| f.code == "SKL005"));

        // SKL006: Invented command in table AND invented command in recipe
        let skl006 = "---\nname: acme-todos\ndescription: Concise desc.\n---\n# acme-todos\nRun `acme-todos schema`.\n\n## Commands\n| Command | Effects | Notes |\n| :--- | :--- | :--- |\n| `todos explode` | write* | fake |\n\n## Recipes\n```sh\nacme-todos todos hallucinate --yes\n```\n";
        let r6 = lint_skill(skl006, Some(&spec), &budget);
        assert!(!r6.passed);
        let skl006_count = r6.findings.iter().filter(|f| f.code == "SKL006").count();
        assert_eq!(skl006_count, 2, "expected table + recipe SKL006: {:?}", r6.findings);

        // SKL007: Flag-dump duplication (>50% of >=6 specific flags)
        let mut wide_target = sample_todo_target();
        wide_target.endpoints[2].params.extend([
            ParamSpec {
                default: None,
                name: "alpha".to_string(),
                cli_flag: "--alpha".to_string(),
                location: ParamLocation::Body,
                param_type: "string".to_string(),
                required: false,
                description: None,
            },
            ParamSpec {
                default: None,
                name: "beta".to_string(),
                cli_flag: "--beta".to_string(),
                location: ParamLocation::Body,
                param_type: "string".to_string(),
                required: false,
                description: None,
            },
            ParamSpec {
                default: None,
                name: "gamma".to_string(),
                cli_flag: "--gamma".to_string(),
                location: ParamLocation::Body,
                param_type: "string".to_string(),
                required: false,
                description: None,
            },
            ParamSpec {
                default: None,
                name: "delta".to_string(),
                cli_flag: "--delta".to_string(),
                location: ParamLocation::Body,
                param_type: "string".to_string(),
                required: false,
                description: None,
            },
        ]);
        let wide_spec = compile_target_to_clispec(&wide_target);
        let skl007 = "---\nname: acme-todos\ndescription: Concise desc.\n---\n# acme-todos\nRun `acme-todos schema`.\nFlags: --todo-id --title --priority --alpha --beta --gamma --delta.\n";
        let r7 = lint_skill(skl007, Some(&wide_spec), &budget);
        assert!(
            r7.findings
                .iter()
                .any(|f| f.code == "SKL007" && f.severity == Severity::Warning)
        );

        // SKL008: Unclosed code fence / unbalanced quotes in recipe
        let skl008 = "---\nname: acme-todos\ndescription: Concise desc.\n---\n# acme-todos\nRun `acme-todos schema`.\n\n## Recipes\n```sh\nacme-todos todos list --cursor \"unclosed\n```\n";
        let r8 = lint_skill(skl008, Some(&spec), &budget);
        assert!(!r8.passed);
        assert!(r8.findings.iter().any(|f| f.code == "SKL008"));

        // SKL009: Unredacted secret & local machine path
        let fake_jwt = format!("eyJhbGciOiJIUzI1NiJ9.{}.sig12345", "payload_data_abc");
        let skl009 = format!(
            "---\nname: acme-todos\ndescription: Concise desc.\n---\n# acme-todos\nRun `acme-todos schema`.\nToken: {fake_jwt}\nPath: /Users/alice/project\n"
        );
        let r9 = lint_skill(&skl009, Some(&spec), &budget);
        assert!(!r9.passed);
        let skl009_count = r9.findings.iter().filter(|f| f.code == "SKL009").count();
        assert!(skl009_count >= 2, "expected secret + local path SKL009: {:?}", r9.findings);

        let skl009_home = "---\nname: acme-todos\ndescription: Concise desc.\n---\n# acme-todos\nRun `acme-todos schema`.\nFile: /home/bob/secrets.txt\n";
        let r9b = lint_skill(skl009_home, Some(&spec), &budget);
        assert!(!r9b.passed);
        assert!(r9b.findings.iter().any(|f| f.code == "SKL009"));

        // SKL010: Unsafe relative links
        let skl010 = "---\nname: acme-todos\ndescription: Concise desc.\n---\n# acme-todos\nRun `acme-todos schema`.\nSee [escape](../outside.md) and [local](file:///tmp/x).\n";
        let r10 = lint_skill(skl010, Some(&spec), &budget);
        assert!(!r10.passed);
        assert!(r10.findings.iter().filter(|f| f.code == "SKL010").count() >= 2);
    }

    #[test]
    fn rejects_unsafe_cli_name_path_traversal() {
        let mut target = sample_todo_target();
        target.cli_name = "../escape".to_string();
        let out_dir = temp_out_dir("bad_name");
        let err = generate_workspace_artifacts(&target, &out_dir).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Usage);
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn handles_zero_endpoints_and_keyword_commands_cleanly() {
        let mut empty_target = sample_todo_target();
        empty_target.auth = AuthFlow::None;
        empty_target.endpoints.clear();
        let spec = compile_target_to_clispec(&empty_target);
        let main_rs = codegen::render_generated_main_rs(&empty_target, &spec);
        assert!(main_rs.contains("#![forbid(unsafe_code)]"));
        assert!(!main_rs.contains("enum AuthCommands"));

        let mut kw_target = sample_todo_target();
        kw_target.endpoints = vec![EndpointSpec {
            command_path: "type match".to_string(),
            description: "Keyword command test".to_string(),
            method: "POST".to_string(),
            path_template: "/v1/{type}".to_string(),
            effects: Effects::NonIdempotent,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            destructive: false,
            idempotency_header: None,
            static_headers: Vec::new(),
            params: vec![
                ParamSpec {
                    default: None,
                    name: "type".to_string(),
                    cli_flag: "--type".to_string(),
                    location: ParamLocation::Path,
                    param_type: "string".to_string(),
                    required: true,
                    description: None,
                },
                ParamSpec {
                    default: None,
                    name: "output".to_string(),
                    cli_flag: "--output".to_string(),
                    location: ParamLocation::Query,
                    param_type: "string".to_string(),
                    required: false,
                    description: None,
                },
            ],
            output_fields: Vec::new(),
            media_type: None,
            evidence_ids: Vec::new(),
        }];
        let kw_spec = compile_target_to_clispec(&kw_target);
        let kw_main = codegen::render_generated_main_rs(&kw_target, &kw_spec);
        assert!(kw_main.contains("arg_type"));
        assert!(kw_main.contains("param-output"));
    }

    #[test]
    fn generated_cli_compiles_passes_clippy_conformance_and_live_http_replay() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::process::Command;
        use std::sync::{Arc, Mutex};

        let target = sample_todo_target();
        let out_dir = temp_out_dir("e2e_compile");
        let artifacts = generate_workspace_artifacts(&target, &out_dir).unwrap();
        let shared_target = std::env::temp_dir().join("cli_anything_codegen_e2e_target");

        // 1. Verify generated crate passes strict clippy (-D warnings, forbid unsafe, deny unwrap/panic).
        let clippy = Command::new("cargo")
            .args(["clippy", "--all-targets", "--", "-D", "warnings"])
            .current_dir(&artifacts.cli_dir)
            .env("CARGO_TARGET_DIR", &shared_target)
            .output()
            .expect("failed to invoke cargo clippy on generated crate");
        assert!(
            clippy.status.success(),
            "generated crate failed clippy:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&clippy.stdout),
            String::from_utf8_lossy(&clippy.stderr)
        );

        // 2. Verify generated crate's own tests/conformance.rs passes.
        let test_out = Command::new("cargo")
            .args(["test"])
            .current_dir(&artifacts.cli_dir)
            .env("CARGO_TARGET_DIR", &shared_target)
            .output()
            .expect("failed to invoke cargo test on generated crate");
        assert!(
            test_out.status.success(),
            "generated crate conformance tests failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&test_out.stdout),
            String::from_utf8_lossy(&test_out.stderr)
        );

        let bin = shared_target.join("debug").join("acme-todos");
        assert!(bin.exists(), "expected compiled binary at {}", bin.display());

        // 3. Verify `schema todos` filters commands cleanly offline.
        let schema_sub = Command::new(&bin).args(["schema", "todos"]).output().unwrap();
        assert!(schema_sub.status.success());
        let schema_val: serde_json::Value = serde_json::from_slice(&schema_sub.stdout).unwrap();
        let cmds = schema_val["commands"].as_array().unwrap();
        assert_eq!(cmds.len(), 4);
        assert!(cmds.iter().all(|c| c["name"].as_str().unwrap().starts_with("todos ")));

        // 4. Verify `auth status` reflects env var without leaking secret value.
        let auth_out = Command::new(&bin)
            .args(["auth", "status", "-o", "json"])
            .env("ACME_TODOS_TOKEN", "super_secret_demo_val")
            .output()
            .unwrap();
        assert!(auth_out.status.success());
        let auth_txt = String::from_utf8_lossy(&auth_out.stdout);
        assert!(!auth_txt.contains("super_secret_demo_val"));
        let auth_val: serde_json::Value = serde_json::from_str(&auth_txt).unwrap();
        assert_eq!(auth_val["authenticated"], true);

        // 5. Verify `--dry-run` redacts auth header and sends zero network traffic.
        let dry = Command::new(&bin)
            .args([
                "todos",
                "create",
                "--title",
                "Ship v1",
                "--priority",
                "1",
                "--idempotency-key",
                "idem_99",
                "--dry-run",
                "-o",
                "json",
            ])
            .env("ACME_TODOS_TOKEN", "super_secret_demo_val")
            .output()
            .unwrap();
        assert!(
            dry.status.success(),
            "dry-run failed: {}",
            String::from_utf8_lossy(&dry.stderr)
        );
        let dry_txt = String::from_utf8_lossy(&dry.stdout);
        assert!(!dry_txt.contains("super_secret_demo_val"));
        let dry_val: serde_json::Value = serde_json::from_str(&dry_txt).unwrap();
        assert_eq!(dry_val["dry_run"], true);
        assert_eq!(dry_val["method"], "POST");
        assert_eq!(dry_val["body"]["title"], "Ship v1");
        assert_eq!(dry_val["body"]["priority"], 1);
        let dry_headers = dry_val["headers"].as_array().unwrap();
        assert!(dry_headers.iter().any(|h| {
            h["name"] == "Authorization" && h["value"] == "Bearer <REDACTED>"
        }));
        assert!(dry_headers.iter().any(|h| {
            h["name"] == "Idempotency-Key" && h["value"] == "idem_99"
        }));

        // 6. Verify destructive non-TTY refusal (exit 6, confirmation_required JSON envelope).
        let no_yes = Command::new(&bin)
            .args(["todos", "delete", "--todo-id", "todo_101", "--no-input"])
            .output()
            .unwrap();
        assert_eq!(no_yes.status.code(), Some(6));
        let err_line = String::from_utf8_lossy(&no_yes.stderr)
            .lines()
            .last()
            .unwrap()
            .to_string();
        let err_json: serde_json::Value = serde_json::from_str(&err_line).unwrap();
        assert_eq!(err_json["error"]["kind"], "confirmation_required");
        assert_eq!(err_json["error"]["exit_code"], 6);

        // 7. Verify `--read-only` hard rail (exit 10, policy_denied JSON envelope).
        let ro = Command::new(&bin)
            .args(["todos", "delete", "--todo-id", "todo_101", "--yes", "--read-only"])
            .output()
            .unwrap();
        assert_eq!(ro.status.code(), Some(10));
        let ro_line = String::from_utf8_lossy(&ro.stderr)
            .lines()
            .last()
            .unwrap()
            .to_string();
        let ro_json: serde_json::Value = serde_json::from_str(&ro_line).unwrap();
        assert_eq!(ro_json["error"]["kind"], "policy_denied");
        assert_eq!(ro_json["error"]["exit_code"], 10);

        // 8. Verify usage error envelope in JSON mode vs clean text in `-o text` mode.
        let bad_json = Command::new(&bin).args(["unknown-cmd"]).output().unwrap();
        assert_eq!(bad_json.status.code(), Some(2));
        let bad_line = String::from_utf8_lossy(&bad_json.stderr)
            .lines()
            .last()
            .unwrap()
            .to_string();
        let bad_val: serde_json::Value = serde_json::from_str(&bad_line).unwrap();
        assert_eq!(bad_val["error"]["kind"], "usage");

        let bad_text = Command::new(&bin)
            .args(["-o", "text", "unknown-cmd"])
            .output()
            .unwrap();
        assert_eq!(bad_text.status.code(), Some(2));
        let bad_text_err = String::from_utf8_lossy(&bad_text.stderr);
        assert!(bad_text_err.contains("Error [usage]:"));
        assert!(!bad_text_err.trim_start().starts_with('{'));

        // 9. Verify real HTTP/1.1 wire execution over TcpStream against local mock server!
        struct CapturedReq {
            line: String,
            headers: Vec<(String, String)>,
            _body: String,
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured: Arc<Mutex<Vec<CapturedReq>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_bg = Arc::clone(&captured);

        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let vt = v.trim().to_string();
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = vt.parse().unwrap_or(0);
                        }
                        headers.push((k.to_string(), vt));
                    }
                }
                let mut body_buf = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut body_buf).unwrap();
                }
                let body_str = String::from_utf8_lossy(&body_buf).into_owned();
                let target_line = req_line.trim().to_string();
                cap_bg.lock().unwrap().push(CapturedReq {
                    line: target_line.clone(),
                    headers,
                    _body: body_str,
                });

                let resp_body = if target_line.starts_with("GET /v1/todos") {
                    r#"{"items":[{"id":"todo_101","title":"Ship wire","done":false},{"id":"todo_102","title":"Verify spec","done":true}],"total":2,"next_cursor":"cur_002"}"#
                } else {
                    r#"{"id":"todo_101","deleted":true}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });

        let base_url = format!("http://{addr}");

        // Request 1: GET /v1/todos?limit=10&cursor=cur_001 with --fields id,title -o toon
        let list_out = Command::new(&bin)
            .args([
                "todos",
                "list",
                "--limit",
                "10",
                "--cursor",
                "cur_001",
                "--fields",
                "id,title",
                "-o",
                "toon",
            ])
            .env("ACME_TODOS_BASE_URL", &base_url)
            .env("ACME_TODOS_TOKEN", "live_tok_123")
            .output()
            .unwrap();
        assert!(
            list_out.status.success(),
            "todos list failed: {}",
            String::from_utf8_lossy(&list_out.stderr)
        );
        let toon = String::from_utf8_lossy(&list_out.stdout);
        assert!(toon.contains("items[2]{id,title}:"), "unexpected TOON:\n{toon}");
        assert!(toon.contains("todo_101,Ship wire"));
        assert!(!toon.contains("false"), "--fields should have excluded 'done'");

        // Request 2: DELETE /v1/todos/todo_101 with --yes --json
        let del_out = Command::new(&bin)
            .args(["todos", "delete", "--todo-id", "todo_101", "--yes", "--json"])
            .env("ACME_TODOS_BASE_URL", &base_url)
            .env("ACME_TODOS_TOKEN", "live_tok_123")
            .output()
            .unwrap();
        assert!(
            del_out.status.success(),
            "todos delete failed: {}",
            String::from_utf8_lossy(&del_out.stderr)
        );
        let del_val: serde_json::Value = serde_json::from_slice(&del_out.stdout).unwrap();
        assert_eq!(del_val["deleted"], true);

        server.join().unwrap();
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].line, "GET /v1/todos?limit=10&cursor=cur_001 HTTP/1.1");
        // Verify ordered headers preserved exact casing and relative order.
        let hdr_names: Vec<&str> = reqs[0].headers.iter().map(|(k, _)| k.as_str()).collect();
        let pos_accept = hdr_names.iter().position(|&h| h == "Accept").unwrap();
        let pos_ver = hdr_names.iter().position(|&h| h == "X-Client-Version").unwrap();
        let pos_auth = hdr_names.iter().position(|&h| h == "Authorization").unwrap();
        assert!(pos_accept < pos_ver && pos_ver < pos_auth);
        assert_eq!(reqs[0].headers[pos_auth].1, "Bearer live_tok_123");
        assert_eq!(reqs[1].line, "DELETE /v1/todos/todo_101 HTTP/1.1");

        // 10. Verify generated Cargo.toml has NO unused `serde` dependency (only clap + serde_json).
        let gen_cargo = std::fs::read_to_string(artifacts.cli_dir.join("Cargo.toml")).unwrap();
        assert!(!gen_cargo.contains("\nserde ="), "unexpected unused serde dep in Cargo.toml");
        assert!(gen_cargo.contains("clap ="));
        assert!(gen_cargo.contains("serde_json ="));

        // 11. Verify `schema` declares `mcp-serve`, `--max-bytes`, `auth login`, `auth logout`, `auth profiles`.
        let full_schema_out = Command::new(&bin).args(["schema"]).output().unwrap();
        assert!(full_schema_out.status.success());
        let full_schema: serde_json::Value = serde_json::from_slice(&full_schema_out.stdout).unwrap();
        let all_cmds = full_schema["commands"].as_array().unwrap();
        assert!(all_cmds.iter().any(|c| c["name"] == "mcp-serve"));
        assert!(all_cmds.iter().any(|c| c["name"] == "auth login"));
        assert!(all_cmds.iter().any(|c| c["name"] == "auth logout"));
        assert!(all_cmds.iter().any(|c| c["name"] == "auth profiles"));
        let global_args = full_schema["global_args"].as_array().unwrap();
        assert!(global_args.iter().any(|g| g["name"] == "--max-bytes"));

        // 12. Verify `--max-bytes` spills large JSON to temp file and prints compact JSON summary.
        let spill_out = Command::new(&bin)
            .args(["schema", "--max-bytes", "120"])
            .output()
            .unwrap();
        assert!(spill_out.status.success());
        let spill_val: serde_json::Value = serde_json::from_slice(&spill_out.stdout).unwrap();
        assert_eq!(spill_val["spilled"], true);
        assert!(spill_val["total_bytes"].as_u64().unwrap() > 120);
        assert_eq!(spill_val["hint"], "Narrow with --fields or --limit");
        let spill_path = PathBuf::from(spill_val["path"].as_str().unwrap());
        assert!(spill_path.exists(), "spilled file must exist at {}", spill_path.display());
        let spilled_doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&spill_path).unwrap()).unwrap();
        assert_eq!(spilled_doc["clispec"], "0.3");
        let _ = std::fs::remove_file(&spill_path);

        // 13. Verify `auth login --token-stdin`, `auth profiles`, `auth status`, `auth logout` + chmod 600.
        let xdg_cfg = out_dir.join("xdg_config");
        std::fs::create_dir_all(&xdg_cfg).unwrap();
        let mut login_child = Command::new(&bin)
            .args(["auth", "login", "--token-stdin", "--profile", "work", "-o", "json"])
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env_remove("ACME_TODOS_TOKEN")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        login_child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"secret_profile_tok_999\n")
            .unwrap();
        let login_out = login_child.wait_with_output().unwrap();
        assert!(
            login_out.status.success(),
            "auth login failed: {}",
            String::from_utf8_lossy(&login_out.stderr)
        );
        let login_txt = String::from_utf8_lossy(&login_out.stdout);
        assert!(!login_txt.contains("secret_profile_tok_999"));
        let login_val: serde_json::Value = serde_json::from_str(&login_txt).unwrap();
        assert_eq!(login_val["authenticated"], true);
        assert_eq!(login_val["profile"], "work");
        assert_eq!(login_val["stored"], true);

        let auth_file = xdg_cfg.join("acme-todos").join("auth.json");
        assert!(auth_file.exists());
        assert!(!xdg_cfg.join("acme-todos").join(".auth.lock").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&auth_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "auth.json must be chmod 600, got {mode:o}");
        }

        let profiles_out = Command::new(&bin)
            .args(["auth", "profiles", "-o", "json"])
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env_remove("ACME_TODOS_TOKEN")
            .output()
            .unwrap();
        assert!(profiles_out.status.success());
        let profiles_txt = String::from_utf8_lossy(&profiles_out.stdout);
        assert!(!profiles_txt.contains("secret_profile_tok_999"));
        let profiles_val: serde_json::Value = serde_json::from_str(&profiles_txt).unwrap();
        assert_eq!(profiles_val["active_profile"], "work");
        assert_eq!(profiles_val["profiles"], serde_json::json!(["work"]));

        let status_cfg = Command::new(&bin)
            .args(["auth", "status", "-o", "json"])
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env_remove("ACME_TODOS_TOKEN")
            .output()
            .unwrap();
        assert!(status_cfg.status.success());
        let status_cfg_val: serde_json::Value = serde_json::from_slice(&status_cfg.stdout).unwrap();
        assert_eq!(status_cfg_val["authenticated"], true);
        assert_eq!(status_cfg_val["profile"], "work");
        assert_eq!(status_cfg_val["source"], "config");

        let logout_out = Command::new(&bin)
            .args(["auth", "logout", "--profile", "work", "-o", "json"])
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env_remove("ACME_TODOS_TOKEN")
            .output()
            .unwrap();
        assert!(logout_out.status.success());
        let logout_val: serde_json::Value = serde_json::from_slice(&logout_out.stdout).unwrap();
        assert_eq!(logout_val["logged_out"], true);

        let status_after = Command::new(&bin)
            .args(["auth", "status", "-o", "json"])
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env_remove("ACME_TODOS_TOKEN")
            .output()
            .unwrap();
        assert!(status_after.status.success());
        let status_after_val: serde_json::Value =
            serde_json::from_slice(&status_after.stdout).unwrap();
        assert_eq!(status_after_val["authenticated"], false);

        // 14. Verify deterministic test hooks (`ACME_TODOS_TEST_CLOCK` + `ACME_TODOS_TEST_RNG_SEED`).
        let run_det_dry = || {
            let out = Command::new(&bin)
                .args([
                    "todos",
                    "create",
                    "--title",
                    "Deterministic",
                    "--priority",
                    "2",
                    "--dry-run",
                    "-o",
                    "json",
                ])
                .env("ACME_TODOS_TEST_CLOCK", "1700000000")
                .env("ACME_TODOS_TEST_RNG_SEED", "42")
                .env_remove("ACME_TODOS_TOKEN")
                .output()
                .unwrap();
            assert!(out.status.success());
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
        };
        let det_a = run_det_dry();
        let det_b = run_det_dry();
        assert_eq!(det_a["headers"], det_b["headers"]);
        let det_hdrs = det_a["headers"].as_array().unwrap();
        assert!(
            det_hdrs
                .iter()
                .any(|h| h["name"] == "X-Request-Id"
                    && h["value"].as_str().unwrap().starts_with("req_1700000000_")),
            "expected deterministic X-Request-Id: {det_hdrs:?}"
        );
        assert!(
            det_hdrs
                .iter()
                .any(|h| h["name"] == "Idempotency-Key"
                    && h["value"].as_str().unwrap().starts_with("idem_1700000000_")),
            "expected deterministic Idempotency-Key: {det_hdrs:?}"
        );

        // 15. Verify cross-process shared rate-limit cooldown (`XDG_CACHE_HOME/<cli>/rate-limit.json`).
        let xdg_cache = out_dir.join("xdg_cache");
        std::fs::create_dir_all(&xdg_cache).unwrap();
        let rl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rl_addr = rl_listener.local_addr().unwrap();
        let rl_server = std::thread::spawn(move || {
            let (mut stream, _) = rl_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).unwrap();
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let body = r#"{"error":"slow down"}"#;
            let resp = format!(
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        });
        let rl_base = format!("http://{rl_addr}");
        let rl_first = Command::new(&bin)
            .args(["todos", "list", "-o", "json"])
            .env("ACME_TODOS_BASE_URL", &rl_base)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .env("ACME_TODOS_TEST_CLOCK", "1700000000")
            .output()
            .unwrap();
        rl_server.join().unwrap();
        assert_eq!(rl_first.status.code(), Some(8));
        assert!(xdg_cache.join("acme-todos").join("rate-limit.json").exists());

        // Second invocation during cooldown fails fast with exit 8 and retry_after_secs == 30 (no server!).
        let rl_second = Command::new(&bin)
            .args(["todos", "list", "-o", "json"])
            .env("ACME_TODOS_BASE_URL", &rl_base)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .env("ACME_TODOS_TEST_CLOCK", "1700000015")
            .output()
            .unwrap();
        assert_eq!(rl_second.status.code(), Some(8));
        let rl_err_line = String::from_utf8_lossy(&rl_second.stderr)
            .lines()
            .last()
            .unwrap()
            .to_string();
        let rl_err_json: serde_json::Value = serde_json::from_str(&rl_err_line).unwrap();
        assert_eq!(rl_err_json["error"]["kind"], "rate_limit");
        assert_eq!(rl_err_json["error"]["details"]["retry_after_secs"], 30);

        // 16. Verify embedded `mcp-serve --families doctor,todos` JSON-RPC 2.0 over stdio.
        let mut mcp_child = Command::new(&bin)
            .args(["mcp-serve", "--families", "doctor,todos"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            let stdin = mcp_child.stdin.as_mut().unwrap();
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
            )
            .unwrap();
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
            )
            .unwrap();
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
            )
            .unwrap();
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"doctor","arguments":{{}}}}}}"#
            )
            .unwrap();
        }
        let mcp_out = mcp_child.wait_with_output().unwrap();
        assert!(
            mcp_out.status.success(),
            "mcp-serve failed: {}",
            String::from_utf8_lossy(&mcp_out.stderr)
        );
        let mcp_lines: Vec<serde_json::Value> = String::from_utf8_lossy(&mcp_out.stdout)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(mcp_lines.len(), 3, "expected 3 responses (notification skipped)");
        assert_eq!(mcp_lines[0]["id"], 1);
        assert_eq!(mcp_lines[0]["result"]["serverInfo"]["name"], "acme-todos");

        assert_eq!(mcp_lines[1]["id"], 2);
        let tools = mcp_lines[1]["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "doctor"));
        assert!(tools.iter().any(|t| t["name"] == "todos_list"));
        assert!(!tools.iter().any(|t| t["name"] == "mcp-serve"));
        assert!(!tools.iter().any(|t| t["name"] == "completions"));

        assert_eq!(mcp_lines[2]["id"], 3);
        assert_eq!(mcp_lines[2]["result"]["isError"], false);
        let doc_text = mcp_lines[2]["result"]["content"][0]["text"].as_str().unwrap();
        let doc_inner: serde_json::Value = serde_json::from_str(doc_text).unwrap();
        assert_eq!(doc_inner["ok"], true);

        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn lint_skill_enforces_skl011_and_skl012() {
        let target = sample_todo_target();
        let spec = codegen::enrich_clispec(&target, &compile_target_to_clispec(&target));
        let budget = SkillBudget::default();

        // SKL011: Destructive command without --yes or --dry-run
        let skl011_del = "---\nname: acme-todos\ndescription: Use when managing Acme todos via CLI.\n---\n# acme-todos\nRun `acme-todos schema`.\n\n## Recipes\n```sh\nacme-todos todos delete --todo-id item_1\n```\n";
        let r_del = lint_skill(skl011_del, Some(&spec), &budget);
        assert!(!r_del.passed);
        assert!(
            r_del
                .findings
                .iter()
                .any(|f| f.code == "SKL011" && f.severity == Severity::Error),
            "expected SKL011 error for unguarded delete: {:?}",
            r_del.findings
        );

        // SKL011: Raw secret flags in argv (--token and --password=)
        let skl011_sec = "---\nname: acme-todos\ndescription: Use when managing Acme todos via CLI.\n---\n# acme-todos\nRun `acme-todos schema`.\n\n## Recipes\n```sh\nacme-todos todos list --token my_secret_val\nacme-todos todos list --password=hunter2\n```\n";
        let r_sec = lint_skill(skl011_sec, Some(&spec), &budget);
        assert!(!r_sec.passed);
        assert_eq!(
            r_sec
                .findings
                .iter()
                .filter(|f| f.code == "SKL011" && f.severity == Severity::Error)
                .count(),
            2,
            "expected 2 SKL011 findings for raw secret flags: {:?}",
            r_sec.findings
        );

        // SKL011 safe case: destructive with --yes and login with --token-stdin pass cleanly
        let skl011_ok = "---\nname: acme-todos\ndescription: Use when managing Acme todos via CLI.\n---\n# acme-todos\nRun `acme-todos schema`.\n\n## Recipes\n```sh\nacme-todos auth login --token-stdin\nacme-todos todos delete --todo-id item_1 --yes\n```\n";
        let r_ok = lint_skill(skl011_ok, Some(&spec), &budget);
        assert!(r_ok.passed, "unexpected findings: {:?}", r_ok.findings);
        assert!(!r_ok.findings.iter().any(|f| f.code == "SKL011"));

        // SKL012: Overly verbose prose sentence (> 35 words) emits Warning (not Error)
        let long_sentence = "This overly verbose prose sentence intentionally contains far more than thirty five distinct words so that the ultra terse token economy linter reliably detects bloated documentation paragraphs and emits a warning encouraging authors to tighten every sentence immediately.";
        let skl012 = format!(
            "---\nname: acme-todos\ndescription: Use when managing Acme todos via CLI.\n---\n# acme-todos\nRun `acme-todos schema`.\n\n{long_sentence}\n"
        );
        let r12 = lint_skill(&skl012, Some(&spec), &budget);
        assert!(r12.passed, "SKL012 should be a warning, not an error: {:?}", r12.findings);
        assert!(
            r12.findings
                .iter()
                .any(|f| f.code == "SKL012" && f.severity == Severity::Warning),
            "expected SKL012 warning: {:?}",
            r12.findings
        );
    }

    #[test]
    fn generate_dist_artifacts_emits_deterministic_release_formula_mise_sbom_and_registry() {
        let target = sample_todo_target();
        let spec = codegen::enrich_clispec(&target, &compile_target_to_clispec(&target));
        let dir_a = temp_out_dir("dist_a");
        let dir_b = temp_out_dir("dist_b");

        let dist_a = generate_dist_artifacts(&target, &spec, 140, 210, 100, &dir_a).unwrap();
        let dist_b = generate_dist_artifacts(&target, &spec, 140, 210, 100, &dir_b).unwrap();

        assert_eq!(dist_a.files_written.len(), 5);
        assert_eq!(dist_a, dist_b);

        for rel in &dist_a.files_written {
            let a = std::fs::read(dir_a.join(rel)).unwrap();
            let b = std::fs::read(dir_b.join(rel)).unwrap();
            assert_eq!(a, b, "non-deterministic dist artifact: {rel}");
        }

        // Verify hardened release.yml
        let release_yml = std::fs::read_to_string(dir_a.join("dist/release.yml")).unwrap();
        assert!(release_yml.contains("permissions:\n  contents: read"));
        assert!(release_yml.contains("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"));
        assert!(release_yml.contains("checksums.txt"));
        assert!(release_yml.contains("sha256sum -c"));

        // Verify Homebrew formula
        let formula = std::fs::read_to_string(dir_a.join("dist/acme-todos.rb")).unwrap();
        assert!(formula.contains("class AcmeTodos < Formula"));
        assert!(formula.contains("depends_on \"rust\" => :build"));
        assert!(formula.contains("acme-todos schema"));

        // Verify mise.toml
        let mise = std::fs::read_to_string(dir_a.join("dist/mise.toml")).unwrap();
        assert!(mise.contains("[tools]"));
        assert!(mise.contains("[tasks.build]"));
        assert!(mise.contains("acme-todos"));

        // Verify CycloneDX 1.5 SBOM
        let sbom_raw = std::fs::read_to_string(dir_a.join("dist/sbom.cdx.json")).unwrap();
        let sbom: serde_json::Value = serde_json::from_str(&sbom_raw).unwrap();
        assert_eq!(sbom["bomFormat"], "CycloneDX");
        assert_eq!(sbom["specVersion"], "1.5");
        assert_eq!(sbom["metadata"]["component"]["name"], "acme-todos");
        let components = sbom["components"].as_array().unwrap();
        assert!(components.iter().any(|c| c["name"] == "clap"));
        assert!(components.iter().any(|c| c["name"] == "serde_json"));
        assert!(!components.iter().any(|c| c["name"] == "serde"));

        // Verify CLI-Hub / clime.sh registry-entry.json
        let reg_raw = std::fs::read_to_string(dir_a.join("dist/registry-entry.json")).unwrap();
        let reg: serde_json::Value = serde_json::from_str(&reg_raw).unwrap();
        assert_eq!(reg["name"], "acme-todos");
        assert_eq!(reg["clispec_version"], "0.3");
        assert_eq!(reg["clispec_score"], 100);
        assert_eq!(reg["skill_words"], 140);
        assert_eq!(reg["skill_tokens"], 210);
        assert_eq!(reg["commands_count"], spec.commands.len());
        assert_eq!(reg["auth_kind"], "bearer_token");
        assert_eq!(reg["target_kind"], "web");

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[cfg(unix)]
    #[test]
    fn write_artifact_ready_rejects_symlink_target() {
        let dir = temp_out_dir("symlink_reject");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.txt");
        std::fs::write(&target, "original").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let mut files = Vec::new();
        let err = write_artifact_ready(&link, "overwritten", &dir, &mut files)
            .expect_err("write_artifact_ready must reject symlink");
        assert!(err.message.contains("symlink"), "unexpected error: {err:?}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_target_spec_renderers_match_materialized_clispec_byte_for_byte() {
        let mut variants = vec![sample_todo_target()];

        let mut no_auth = sample_todo_target();
        no_auth.auth = AuthFlow::None;
        no_auth.auth_alternatives.clear();
        variants.push(no_auth);

        let mut alt_password = sample_todo_target();
        alt_password.auth = AuthFlow::None;
        alt_password.auth_alternatives = vec![AuthFlow::PasswordLogin {
            login_path: "/login".to_string(),
            username_field: "/email".to_string(),
            password_field: "/password".to_string(),
            password_md5: false,
            static_fields: Vec::new(),
            bearer: false,
            form_urlencoded: false,
        }];
        variants.push(alt_password);

        for target in &variants {
            let mut spec = compile_target_to_clispec(target);
            codegen::enrich_clispec_in_place(target, &mut spec);
            let expected_clispec = render_clispec_json_pretty(&spec);
            let expected_kdl = render_usage_kdl(&spec);
            let expected_opencli = render_opencli_json_pretty(&spec).unwrap();
            let expected_skill = render_minimal_skill(target, &spec);

            let direct = render_enriched_specs_from_target(target);
            let direct_skill = skill::render_minimal_skill_for_target(target);

            assert_eq!(direct.clispec_json, expected_clispec);
            assert_eq!(direct.usage_kdl, expected_kdl);
            assert_eq!(direct.opencli_json, expected_opencli);
            assert_eq!(direct_skill, expected_skill);
        }
    }
}
