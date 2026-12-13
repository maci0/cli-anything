use cli_anything_ir::clispec::FieldItems;
use cli_anything_ir::{
    ArgSpec, Cardinality, CliSpecDocument, CommandSpec, Effects, FieldType, OutcomeSpec,
    OutputDefaults, OutputField, OutputKind,
};

/// Builds `cli-anything`'s own `clispec` v0.3 document (offline, zero auth).
///
/// Must always score 100/100 (0 errors, 0 warnings) under `validate_clispec`.
pub fn own_clispec() -> CliSpecDocument {
    CliSpecDocument {
        clispec: "0.3".to_string(),
        name: "cli-anything".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        description: Some(
            "Compile authorized web/mobile/desktop captures or API specs into clig + clispec v0.3 wire-faithful Rust CLIs and minimal-word agent skills."
                .to_string(),
        ),
        output: OutputDefaults::default(),
        global_args: CliSpecDocument::standard_global_args(),
        commands: vec![
            schema_command(),
            doctor_command(),
            inspect_command(),
            synthesize_command(),
            generate_command(),
            replay_command(),
            diff_command(),
            score_command(),
            skill_lint_command(),
            gate_command(),
            obligations_command(),
            selftest_command(),
            mcp_command(),
            completions_command(),
            usage_spec_command(),
        ],
        errors: CliSpecDocument::standard_errors(),
        outcomes: vec![OutcomeSpec {
            code: 1,
            name: "check_failed_or_diff_found".to_string(),
            description:
                "Non-error verification outcome: wire diff found, conformance/skill lint failed, gate/selftest failed, or pending obligations detected."
                    .to_string(),
        }],
    }
}

fn arg(
    name: &str,
    short: Option<&str>,
    arg_type: &str,
    required: bool,
    default: Option<serde_json::Value>,
    description: &str,
) -> ArgSpec {
    ArgSpec {
        name: name.to_string(),
        short: short.map(ToString::to_string),
        arg_type: arg_type.to_string(),
        required,
        default,
        description: Some(description.to_string()),
    }
}

fn scalar_field(name: &str, field_type: FieldType) -> OutputField {
    OutputField {
        name: name.to_string(),
        field_type,
        nullable: false,
        enum_values: Vec::new(),
        items: None,
        fields: None,
    }
}

fn array_field(name: &str, item_type: FieldType, item_fields: Option<Vec<OutputField>>) -> OutputField {
    OutputField {
        name: name.to_string(),
        field_type: FieldType::Array,
        nullable: false,
        enum_values: Vec::new(),
        items: Some(Box::new(FieldItems {
            field_type: item_type,
            fields: item_fields,
        })),
        fields: None,
    }
}

fn data_cmd(
    name: &str,
    description: &str,
    effects: Effects,
    args: Vec<ArgSpec>,
    output_fields: Vec<OutputField>,
    stdout_schema: Option<serde_json::Value>,
    errors: &[&str],
) -> CommandSpec {
    CommandSpec {
        name: name.to_string(),
        description: description.to_string(),
        effects,
        output_kind: OutputKind::Data,
        cardinality: Some(Cardinality::Single),
        pagination: None,
        fields_arg: None,
        stream_format: None,
        media_type: None,
        confirmation_bypass_arg: None,
        idempotency_key_arg: None,
        requires_tty: false,
        args,
        output_fields,
        stdout_schema,
        errors: errors.iter().map(|s| (*s).to_string()).collect(),
    }
}

fn schema_command() -> CommandSpec {
    data_cmd(
        "schema",
        "Output cli-anything's own clispec v0.3 document (offline, zero auth)",
        Effects::ReadOnly,
        vec![arg(
            "subpath",
            None,
            "string[]",
            false,
            None,
            "Optional command prefix tokens to filter commands",
        )],
        Vec::new(),
        Some(serde_json::json!({"type": "object"})),
        &["usage", "not_found"],
    )
}

fn doctor_command() -> CommandSpec {
    data_cmd(
        "doctor",
        "Check local toolchain, policy defaults, and offline replay readiness",
        Effects::ReadOnly,
        Vec::new(),
        vec![
            scalar_field("ok", FieldType::Boolean),
            scalar_field("version", FieldType::String),
            array_field(
                "checks",
                FieldType::Object,
                Some(vec![
                    scalar_field("name", FieldType::String),
                    scalar_field("ok", FieldType::Boolean),
                    scalar_field("detail", FieldType::String),
                ]),
            ),
        ],
        None,
        &["internal"],
    )
}

fn inspect_command() -> CommandSpec {
    data_cmd(
        "inspect",
        "Inspect a target capture, API spec, or authorized bundle without writing files",
        Effects::ReadOnly,
        vec![
            arg(
                "path",
                None,
                "string",
                true,
                None,
                "Path to HAR 1.2 capture, OpenAPI spec, JS bundle, or target artifact",
            ),
            arg(
                "--policy",
                None,
                "string",
                false,
                Some(serde_json::json!("clean-room")),
                "Inspection policy mode: clean-room or authorized-deep",
            ),
        ],
        vec![
            scalar_field("input", FieldType::String),
            scalar_field("detected_kind", FieldType::String),
            scalar_field("format", FieldType::String),
            scalar_field("policy_used", FieldType::String),
            array_field("discovered_origins", FieldType::String, None),
            scalar_field("discovered_endpoints", FieldType::Integer),
            scalar_field("auth_detected", FieldType::Object),
            scalar_field("evidence_count", FieldType::Integer),
            array_field(
                "residual_unknowns",
                FieldType::Object,
                Some(vec![
                    scalar_field("id", FieldType::String),
                    scalar_field("kind", FieldType::String),
                    scalar_field("question", FieldType::String),
                    scalar_field("suggested_action", FieldType::String),
                    scalar_field("resolved", FieldType::Boolean),
                ]),
            ),
        ],
        None,
        &["usage", "not_found", "policy_denied", "internal"],
    )
}

fn synthesize_command() -> CommandSpec {
    data_cmd(
        "synthesize",
        "Scrub capture/spec into redacted cassettes, evidence ledger, TargetSpec IR, and clispec workspace",
        Effects::Idempotent,
        vec![
            arg(
                "input",
                None,
                "string",
                true,
                None,
                "Input HAR 1.2 capture or OpenAPI JSON specification",
            ),
            arg(
                "--name",
                None,
                "string",
                true,
                None,
                "Generated CLI binary name",
            ),
            arg(
                "--out",
                None,
                "string",
                true,
                None,
                "Output workspace directory",
            ),
            arg(
                "--policy",
                None,
                "string",
                false,
                Some(serde_json::json!("clean-room")),
                "Inspection policy mode: clean-room or authorized-deep",
            ),
        ],
        vec![
            scalar_field("workspace_dir", FieldType::String),
            scalar_field("cli_name", FieldType::String),
            scalar_field("endpoints", FieldType::Integer),
            scalar_field("cassettes_written", FieldType::Integer),
            scalar_field("redactions", FieldType::Integer),
            scalar_field("evidence_count", FieldType::Integer),
            scalar_field("unknowns", FieldType::Integer),
            scalar_field("clispec_score", FieldType::Integer),
        ],
        None,
        &["usage", "not_found", "policy_denied", "conflict", "internal"],
    )
}

fn generate_command() -> CommandSpec {
    data_cmd(
        "generate",
        "Generate standalone Rust CLI, minimal SKILL.md, usage.kdl, opencli.json, and tests from workspace",
        Effects::Idempotent,
        vec![arg(
            "ws_dir",
            None,
            "string",
            true,
            None,
            "Workspace directory created by synthesize",
        )],
        vec![
            scalar_field("cli_dir", FieldType::String),
            scalar_field("skill_path", FieldType::String),
            scalar_field("clispec_path", FieldType::String),
            scalar_field("usage_path", FieldType::String),
            scalar_field("opencli_path", FieldType::String),
            array_field("files_written", FieldType::String, None),
        ],
        None,
        &["usage", "not_found", "policy_denied", "internal"],
    )
}

fn replay_command() -> CommandSpec {
    data_cmd(
        "replay",
        "Replay workspace cassettes against the local offline replay server to verify wire parity",
        Effects::ReadOnly,
        vec![arg(
            "ws_dir",
            None,
            "string",
            true,
            None,
            "Workspace directory containing cassettes",
        )],
        vec![
            scalar_field("passed", FieldType::Boolean),
            scalar_field("workspace_dir", FieldType::String),
            scalar_field("cassette_file", FieldType::String),
            scalar_field("exchanges_replayed", FieldType::Integer),
            scalar_field("status_matches", FieldType::Integer),
            scalar_field("diff", FieldType::Object),
        ],
        None,
        &["usage", "not_found", "network", "conflict", "internal"],
    )
}

fn diff_command() -> CommandSpec {
    data_cmd(
        "diff",
        "Run byte and semantic wire diff between two JSONL cassettes (exit 1 when diffs exist)",
        Effects::ReadOnly,
        vec![
            arg(
                "expected_cassette",
                None,
                "string",
                true,
                None,
                "Path to expected baseline .cassette.jsonl",
            ),
            arg(
                "actual_cassette",
                None,
                "string",
                true,
                None,
                "Path to actual .cassette.jsonl",
            ),
            arg(
                "--normalize-key-order",
                None,
                "boolean",
                false,
                Some(serde_json::json!(false)),
                "Ignore JSON object key ordering differences",
            ),
            arg(
                "--no-strict-header-order",
                None,
                "boolean",
                false,
                Some(serde_json::json!(false)),
                "Allow wire headers to appear in any order",
            ),
        ],
        vec![
            scalar_field("matched", FieldType::Boolean),
            scalar_field("exchanges_compared", FieldType::Integer),
            array_field(
                "findings",
                FieldType::Object,
                Some(vec![
                    scalar_field("exchange_index", FieldType::Integer),
                    scalar_field("category", FieldType::String),
                    scalar_field("location", FieldType::String),
                    scalar_field("expected", FieldType::String),
                    scalar_field("actual", FieldType::String),
                ]),
            ),
        ],
        None,
        &["usage", "not_found", "internal"],
    )
}

fn score_command() -> CommandSpec {
    data_cmd(
        "score",
        "Validate and score a clispec v0.3 JSON document (0-100; exit 1 on failure)",
        Effects::ReadOnly,
        vec![
            arg(
                "schema_json_path",
                None,
                "string",
                true,
                None,
                "Path to clispec v0.3 JSON file (or '-' for stdin)",
            ),
            arg(
                "--strict",
                None,
                "boolean",
                false,
                Some(serde_json::json!(false)),
                "Treat advisory lint warnings as failures (exit 1)",
            ),
        ],
        vec![
            scalar_field("valid", FieldType::Boolean),
            scalar_field("score", FieldType::Integer),
            scalar_field("error_count", FieldType::Integer),
            scalar_field("warning_count", FieldType::Integer),
            array_field(
                "findings",
                FieldType::Object,
                Some(vec![
                    scalar_field("code", FieldType::String),
                    scalar_field("severity", FieldType::String),
                    scalar_field("path", FieldType::String),
                    scalar_field("message", FieldType::String),
                ]),
            ),
        ],
        None,
        &["usage", "not_found", "internal"],
    )
}

fn skill_lint_command() -> CommandSpec {
    data_cmd(
        "skill-lint",
        "Lint a SKILL.md for minimal-word token budget, command accuracy, and secret/path hygiene",
        Effects::ReadOnly,
        vec![
            arg(
                "skill_md_path",
                None,
                "string",
                true,
                None,
                "Path to SKILL.md file",
            ),
            arg(
                "--schema",
                None,
                "string",
                false,
                None,
                "Optional clispec v0.3 JSON file to verify documented commands against",
            ),
            arg(
                "--max-words",
                None,
                "integer",
                false,
                Some(serde_json::json!(200)),
                "Maximum allowed body word count",
            ),
            arg(
                "--max-tokens",
                None,
                "integer",
                false,
                Some(serde_json::json!(450)),
                "Maximum allowed estimated body token count",
            ),
        ],
        vec![
            scalar_field("passed", FieldType::Boolean),
            scalar_field("description_words", FieldType::Integer),
            scalar_field("body_words", FieldType::Integer),
            scalar_field("estimated_tokens", FieldType::Integer),
            array_field(
                "findings",
                FieldType::Object,
                Some(vec![
                    scalar_field("code", FieldType::String),
                    scalar_field("severity", FieldType::String),
                    scalar_field("message", FieldType::String),
                ]),
            ),
        ],
        None,
        &["usage", "not_found", "internal"],
    )
}

fn gate_command() -> CommandSpec {
    data_cmd(
        "gate",
        "Run all 5 deterministic verification gates against a synthesized workspace",
        Effects::ReadOnly,
        vec![arg(
            "ws_dir",
            None,
            "string",
            true,
            None,
            "Workspace directory to verify",
        )],
        vec![
            scalar_field("passed", FieldType::Boolean),
            scalar_field("overall_score", FieldType::Integer),
            array_field(
                "gates",
                FieldType::Object,
                Some(vec![
                    scalar_field("gate", FieldType::String),
                    scalar_field("passed", FieldType::Boolean),
                    scalar_field("score", FieldType::Integer),
                    array_field("findings", FieldType::String, None),
                ]),
            ),
        ],
        None,
        &["usage", "not_found", "conflict", "internal"],
    )
}

fn obligations_command() -> CommandSpec {
    data_cmd(
        "obligations",
        "Inspect pending verification obligations and residual unknowns for a workspace",
        Effects::ReadOnly,
        vec![
            arg(
                "ws_dir",
                None,
                "string",
                true,
                None,
                "Workspace directory containing obligations.toml",
            ),
            arg(
                "--check",
                None,
                "boolean",
                false,
                Some(serde_json::json!(false)),
                "Exit with outcome code 1 if any obligations remain pending",
            ),
        ],
        vec![
            scalar_field("all_satisfied", FieldType::Boolean),
            scalar_field("pending_count", FieldType::Integer),
            array_field(
                "items",
                FieldType::Object,
                Some(vec![
                    scalar_field("id", FieldType::String),
                    scalar_field("kind", FieldType::String),
                    scalar_field("status", FieldType::String),
                    scalar_field("detail", FieldType::String),
                ]),
            ),
        ],
        None,
        &["usage", "not_found", "internal"],
    )
}

fn selftest_command() -> CommandSpec {
    data_cmd(
        "selftest",
        "Plant deterministic wire, clispec, and skill mutations to prove verification gates catch them",
        Effects::ReadOnly,
        Vec::new(),
        vec![
            scalar_field("passed", FieldType::Boolean),
            scalar_field("caught_count", FieldType::Integer),
            scalar_field("total_count", FieldType::Integer),
            array_field(
                "checks",
                FieldType::Object,
                Some(vec![
                    scalar_field("id", FieldType::String),
                    scalar_field("fault", FieldType::String),
                    scalar_field("caught", FieldType::Boolean),
                    scalar_field("detail", FieldType::String),
                ]),
            ),
        ],
        None,
        &["internal"],
    )
}

fn mcp_command() -> CommandSpec {
    CommandSpec {
        name: "mcp".to_string(),
        description: "Start scoped JSON-RPC 2.0 MCP stdio server (honors CLI_ANYTHING_MCP_FAMILIES)"
            .to_string(),
        effects: Effects::ReadOnly,
        output_kind: OutputKind::Stream,
        cardinality: None,
        pagination: None,
        fields_arg: None,
        stream_format: Some("jsonrpc-ndjson".to_string()),
        media_type: None,
        confirmation_bypass_arg: None,
        idempotency_key_arg: None,
        requires_tty: false,
        args: vec![arg(
            "--families",
            None,
            "string",
            false,
            None,
            "Comma-separated tool families to expose (e.g. inspect,verify)",
        )],
        output_fields: Vec::new(),
        stdout_schema: None,
        errors: vec!["usage".to_string(), "internal".to_string()],
    }
}

fn completions_command() -> CommandSpec {
    CommandSpec {
        name: "completions".to_string(),
        description: "Generate shell completion script (opaque output unaffected by -o)".to_string(),
        effects: Effects::ReadOnly,
        output_kind: OutputKind::Opaque,
        cardinality: None,
        pagination: None,
        fields_arg: None,
        stream_format: None,
        media_type: Some("text/plain".to_string()),
        confirmation_bypass_arg: None,
        idempotency_key_arg: None,
        requires_tty: false,
        args: vec![arg(
            "shell",
            None,
            "string",
            true,
            None,
            "Target shell: bash, zsh, fish, powershell, or elvish",
        )],
        output_fields: Vec::new(),
        stdout_schema: None,
        errors: vec!["usage".to_string()],
    }
}

fn usage_spec_command() -> CommandSpec {
    CommandSpec {
        name: "usage-spec".to_string(),
        description: "Render companion jdx/usage KDL specification (opaque output unaffected by -o)"
            .to_string(),
        effects: Effects::ReadOnly,
        output_kind: OutputKind::Opaque,
        cardinality: None,
        pagination: None,
        fields_arg: None,
        stream_format: None,
        media_type: Some("text/plain".to_string()),
        confirmation_bypass_arg: None,
        idempotency_key_arg: None,
        requires_tty: false,
        args: Vec::new(),
        output_fields: Vec::new(),
        stdout_schema: None,
        errors: vec!["internal".to_string()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cli_anything_ir::{render_usage_kdl, validate_clispec};

    #[test]
    fn own_clispec_scores_100_with_zero_findings() {
        let doc = own_clispec();
        let report = validate_clispec(&doc);
        assert!(report.valid, "findings: {:?}", report.findings);
        assert_eq!(report.error_count, 0, "errors: {:?}", report.findings);
        assert_eq!(report.warning_count, 0, "warnings: {:?}", report.findings);
        assert_eq!(report.score, 100);
    }

    #[test]
    fn own_clispec_declares_all_fifteen_subcommands() {
        let doc = own_clispec();
        let expected = [
            "schema",
            "doctor",
            "inspect",
            "synthesize",
            "generate",
            "replay",
            "diff",
            "score",
            "skill-lint",
            "gate",
            "obligations",
            "selftest",
            "mcp",
            "completions",
            "usage-spec",
        ];
        assert_eq!(doc.commands.len(), expected.len());
        for name in expected {
            assert!(
                doc.commands.iter().any(|c| c.name == name),
                "missing command '{name}' in own_clispec"
            );
        }
    }

    #[test]
    fn own_clispec_subtree_filtering_and_usage_kdl() {
        let doc = own_clispec();
        let filtered = doc.filter_subtree("diff");
        assert_eq!(filtered.commands.len(), 1);
        assert_eq!(filtered.commands[0].name, "diff");

        let kdl = render_usage_kdl(&doc);
        assert!(kdl.contains("name \"cli-anything\""));
        assert!(kdl.contains("cmd \"schema\""));
        assert!(kdl.contains("cmd \"usage-spec\""));
    }
}
