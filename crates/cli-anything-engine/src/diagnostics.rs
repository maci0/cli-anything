use cli_anything_codegen::{SkillBudget, lint_skill};
use cli_anything_evidence::EvidenceId;
use cli_anything_ir::{
    AuthFlow, Cardinality, EndpointSpec, OutputField, OutputKind, PaginationSpec, PaginationStyle,
    PolicyMode, TargetKind, TargetSpec, compile_target_to_clispec, validate_clispec,
};
use cli_anything_wire::{MutationCheck, ReplayServer, run_wire_selftest};
use serde::{Deserialize, Serialize};
use std::process::Command;

/// Single environment readiness probe emitted by [`doctor_report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// Environment and toolchain readiness summary emitted by [`doctor_report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub version: String,
    pub checks: Vec<DoctorCheck>,
}

/// End-to-end planted-mutation verification summary returned by [`run_full_selftest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullSelftestReport {
    pub passed: bool,
    pub caught_count: usize,
    pub total_count: usize,
    pub checks: Vec<MutationCheck>,
}

/// Checks local toolchain availability (`rustc`, `cargo`, `git`), workspace default
/// Clean-Room policy, and local TCP loopback offline replay capability.
pub fn doctor_report() -> DoctorReport {
    let mut checks = vec![
        check_command_version("rustc", &["--version"]),
        check_command_version("cargo", &["--version"]),
        check_command_version("git", &["--version"]),
    ];

    let default_policy = PolicyMode::default();
    checks.push(DoctorCheck {
        name: "default_policy".to_string(),
        ok: default_policy == PolicyMode::CleanRoom,
        detail: match default_policy {
            PolicyMode::CleanRoom => {
                "clean-room (explicit --policy authorized-deep required for deep inspection)"
                    .to_string()
            }
            PolicyMode::AuthorizedDeep => "authorized-deep (unexpected default)".to_string(),
        },
    });

    let replay_check = match ReplayServer::new(Vec::new()).start() {
        Ok(handle) => {
            let url = handle.base_url();
            let _ = handle.shutdown();
            DoctorCheck {
                name: "offline_replay".to_string(),
                ok: true,
                detail: format!("local HTTP/1.1 loopback replay server ready ({url})"),
            }
        }
        Err(err) => DoctorCheck {
            name: "offline_replay".to_string(),
            ok: false,
            detail: format!("loopback replay unavailable: {}", err.message),
        },
    };
    checks.push(replay_check);

    let ok = checks.iter().all(|c| c.ok);
    DoctorReport {
        ok,
        version: env!("CARGO_PKG_VERSION").to_string(),
        checks,
    }
}

fn check_command_version(cmd: &str, args: &[&str]) -> DoctorCheck {
    match Command::new(cmd).args(args).output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            DoctorCheck {
                name: cmd.to_string(),
                ok: true,
                detail: if text.is_empty() {
                    "available".to_string()
                } else {
                    text
                },
            }
        }
        Ok(out) => DoctorCheck {
            name: cmd.to_string(),
            ok: false,
            detail: format!("exited with status {}", out.status),
        },
        Err(err) => DoctorCheck {
            name: cmd.to_string(),
            ok: false,
            detail: format!("not found or unreadable: {err}"),
        },
    }
}

/// Combines wire-level mutation checks (`cli_anything_wire::run_wire_selftest`) with
/// planted `clispec` conformance violation, `SKILL.md` word-bloat mutation, and
/// `SKILL.md` invented-command mutation checks to prove every gate rejects broken artifacts.
pub fn run_full_selftest() -> FullSelftestReport {
    let wire_report = run_wire_selftest();
    let mut checks = wire_report.checks;

    let baseline_target = sample_target_spec();
    let baseline_clispec = compile_target_to_clispec(&baseline_target);

    // MUT007: Planted clispec violation (strip pagination from an unbounded command & add dangling error ref).
    let mut broken_clispec = baseline_clispec.clone();
    for cmd in &mut broken_clispec.commands {
        if cmd.name == "todos list" {
            cmd.pagination = None;
            cmd.errors.push("nonexistent_error_kind".to_string());
        }
    }
    let clispec_res = validate_clispec(&broken_clispec);
    checks.push(MutationCheck {
        id: "MUT007".to_string(),
        fault: "strip pagination from unbounded command and add dangling error ref in clispec"
            .to_string(),
        caught: !clispec_res.valid && clispec_res.error_count >= 2,
        detail: format!(
            "valid={}, score={}, errors={}",
            clispec_res.valid, clispec_res.score, clispec_res.error_count
        ),
    });

    // MUT008: Planted SKILL.md word-bloat mutation (> 200 body words).
    let budget = SkillBudget::default();
    let filler = "word ".repeat(budget.max_body_words + 40);
    let bloated_skill = format!(
        "---\nname: demo-cli\ndescription: Concise CLI for demo todos.\n---\n\n# demo-cli\n\nRun `demo-cli schema` for flags.\n\n{filler}\n"
    );
    let bloat_res = lint_skill(&bloated_skill, Some(&baseline_clispec), &budget);
    checks.push(MutationCheck {
        id: "MUT008".to_string(),
        fault: "inflate SKILL.md body beyond 200-word budget".to_string(),
        caught: !bloat_res.passed && bloat_res.body_words > budget.max_body_words,
        detail: format!(
            "passed={}, body_words={}, findings={}",
            bloat_res.passed,
            bloat_res.body_words,
            bloat_res.findings.len()
        ),
    });

    // MUT009: Planted invented-command mutation in SKILL.md table not present in clispec.
    let invented_skill = "---\nname: demo-cli\ndescription: Manage demo todos with wire-faithful JSON output.\n---\n\n# demo-cli\n\nExact flags: run `demo-cli schema [cmd]` (offline, zero auth).\n\n## Commands\n| Command | Effects | Purpose |\n| :--- | :--- | :--- |\n| `todos list` | read | List todos |\n| `ghost nuke-everything` | idemp | Hallucinated command not in clispec |\n";
    let invented_res = lint_skill(invented_skill, Some(&baseline_clispec), &budget);
    checks.push(MutationCheck {
        id: "MUT009".to_string(),
        fault: "inject invented command 'ghost nuke-everything' into SKILL.md table".to_string(),
        caught: !invented_res.passed,
        detail: format!(
            "passed={}, findings={}",
            invented_res.passed,
            invented_res.findings.len()
        ),
    });

    let caught_count = checks.iter().filter(|c| c.caught).count();
    let total_count = checks.len();
    FullSelftestReport {
        passed: caught_count == total_count,
        caught_count,
        total_count,
        checks,
    }
}

fn sample_target_spec() -> TargetSpec {
    TargetSpec {
        schema_version: 1,
        cli_name: "demo-cli".to_string(),
        version: "0.1.0".to_string(),
        description: "Selftest demo CLI".to_string(),
        kind: TargetKind::Web,
        policy: PolicyMode::CleanRoom,
        base_url: "https://api.example.com".to_string(),
        extra_origins: Vec::new(),
        auth: AuthFlow::None,
        auth_alternatives: Vec::new(),
        endpoints: vec![EndpointSpec {
            command_path: "todos list".to_string(),
            description: "List todos".to_string(),
            method: "GET".to_string(),
            path_template: "/v1/todos".to_string(),
            effects: cli_anything_ir::Effects::ReadOnly,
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
            static_headers: Vec::new(),
            params: Vec::new(),
            output_fields: vec![OutputField {
                name: "id".to_string(),
                field_type: cli_anything_ir::FieldType::String,
                nullable: false,
                enum_values: Vec::new(),
                items: None,
                fields: None,
            }],
            media_type: None,
            evidence_ids: vec![EvidenceId::from_material("selftest", "todos", b"ok")],
        }],
        unknowns: Vec::new(),
    }
}
