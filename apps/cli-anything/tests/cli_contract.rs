#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use cli_anything_ir::{CliSpecDocument, validate_clispec};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_cli-anything")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cli-anything-test-{prefix}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .current_dir(repo_root())
        .output()
        .unwrap()
}

fn parse_stdout_json(out: &Output) -> Value {
    let s = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&s).unwrap_or_else(|e| {
        panic!(
            "expected valid JSON on stdout, got error {e}\nstdout:\n{s}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn assert_stderr_error_envelope(out: &Output, expected_kind: &str, expected_code: i32) {
    assert_eq!(out.status.code(), Some(expected_code));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let last_line = stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .expect("expected error envelope on stderr");
    let parsed: Value = serde_json::from_str(last_line)
        .unwrap_or_else(|e| panic!("stderr last line must be valid single-line JSON: {e}\nline: {last_line}"));
    assert_eq!(parsed["error"]["kind"], expected_kind);
    assert_eq!(parsed["error"]["exit_code"], expected_code);
}

#[test]
fn root_help_exits_zero_and_mentions_schema() {
    let out = run_cli(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("schema"), "help must mention schema: {stdout}");
}

#[test]
fn schema_is_offline_valid_100_and_supports_subpath() {
    let out = run_cli(&["schema"]);
    assert_eq!(out.status.code(), Some(0));
    let doc: CliSpecDocument = serde_json::from_slice(&out.stdout).unwrap();
    let report = validate_clispec(&doc);
    assert!(report.valid, "findings: {:?}", report.findings);
    assert_eq!(report.score, 100);
    assert_eq!(report.warning_count, 0);

    let sub = run_cli(&["schema", "diff"]);
    assert_eq!(sub.status.code(), Some(0));
    let sub_doc: CliSpecDocument = serde_json::from_slice(&sub.stdout).unwrap();
    assert_eq!(sub_doc.commands.len(), 1);
    assert_eq!(sub_doc.commands[0].name, "diff");

    let missing = run_cli(&["schema", "does-not-exist"]);
    assert_stderr_error_envelope(&missing, "not_found", 4);
}

#[test]
fn explicit_text_output_wins_when_piped_without_ansi() {
    let out = run_cli(&["-o", "text", "doctor"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains('\x1b'), "piped -o text must strip ANSI");
    assert!(stdout.contains("version:"));
    // Confirm it is text, not JSON
    assert!(serde_json::from_str::<Value>(&stdout).is_err());
}

#[test]
fn all_structured_formats_work_on_doctor() {
    let json_out = run_cli(&["--json", "doctor"]);
    assert_eq!(json_out.status.code(), Some(0));
    let v = parse_stdout_json(&json_out);
    assert_eq!(v["ok"], true);

    let yaml_out = run_cli(&["doctor", "-o", "yaml"]);
    assert_eq!(yaml_out.status.code(), Some(0));
    let yaml = String::from_utf8_lossy(&yaml_out.stdout);
    assert!(yaml.contains("ok: true"));

    let toon_out = run_cli(&["doctor", "-o", "toon"]);
    assert_eq!(toon_out.status.code(), Some(0));
    let toon = String::from_utf8_lossy(&toon_out.stdout);
    assert!(toon.contains("ok: true"));
    assert!(toon.contains("checks["));

    let ndjson_out = run_cli(&["doctor", "-o", "ndjson"]);
    assert_eq!(ndjson_out.status.code(), Some(0));
    for line in String::from_utf8_lossy(&ndjson_out.stdout).lines() {
        let parsed: Value = serde_json::from_str(line).unwrap();
        assert!(parsed.is_object());
    }
}

#[test]
fn opaque_commands_ignore_json_flag() {
    let comp = run_cli(&["-o", "json", "completions", "bash"]);
    assert_eq!(comp.status.code(), Some(0));
    let comp_text = String::from_utf8_lossy(&comp.stdout);
    assert!(comp_text.contains("cli-anything"));
    assert!(serde_json::from_str::<Value>(&comp_text).is_err());

    let usage = run_cli(&["--json", "usage-spec"]);
    assert_eq!(usage.status.code(), Some(0));
    let usage_text = String::from_utf8_lossy(&usage.stdout);
    assert!(usage_text.contains("name \"cli-anything\""));
    assert!(serde_json::from_str::<Value>(&usage_text).is_err());
}

#[test]
fn read_only_blocks_mutating_commands_with_policy_denied() {
    let tmp = unique_temp_dir("readonly");
    let out_ws = tmp.join("ws");
    let syn = run_cli(&[
        "--read-only",
        "synthesize",
        "fixtures/sample-todo.har",
        "--name",
        "todo-cli",
        "--out",
        out_ws.to_str().unwrap(),
    ]);
    assert_stderr_error_envelope(&syn, "policy_denied", 10);
    assert!(!out_ws.exists(), "--read-only must not create workspace");

    let gen_out = run_cli(&["generate", out_ws.to_str().unwrap(), "--read-only"]);
    assert_stderr_error_envelope(&gen_out, "policy_denied", 10);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn clean_room_blocks_deep_targets_and_usage_errors_emit_envelope() {
    let apk = run_cli(&["inspect", "app.apk"]);
    assert_stderr_error_envelope(&apk, "policy_denied", 10);

    let bogus = run_cli(&["--not-a-real-flag"]);
    assert_stderr_error_envelope(&bogus, "usage", 2);
}

#[test]
fn full_pipeline_e2e_and_diff_outcome_code_1() {
    let tmp = unique_temp_dir("e2e");
    let ws = tmp.join("todo-ws");
    let ws_str = ws.to_str().unwrap();

    // 1. Inspect
    let insp = run_cli(&["inspect", "fixtures/sample-todo.har"]);
    assert_eq!(insp.status.code(), Some(0));
    let insp_val = parse_stdout_json(&insp);
    assert!(insp_val["discovered_endpoints"].as_u64().unwrap() > 0);

    // 2. Synthesize
    let syn = run_cli(&[
        "synthesize",
        "fixtures/sample-todo.har",
        "--name",
        "todo-cli",
        "--out",
        ws_str,
    ]);
    assert_eq!(syn.status.code(), Some(0));
    let syn_val = parse_stdout_json(&syn);
    assert_eq!(syn_val["clispec_score"], 100);
    assert!(syn_val["redactions"].as_u64().unwrap() > 0);

    // 3. Generate
    let gen_out = run_cli(&["generate", ws_str]);
    assert_eq!(gen_out.status.code(), Some(0));
    let gen_val = parse_stdout_json(&gen_out);
    assert!(Path::new(gen_val["skill_path"].as_str().unwrap()).is_file());

    // 4. Replay
    let rep = run_cli(&["replay", ws_str]);
    assert_eq!(
        rep.status.code(),
        Some(0),
        "replay stderr: {}",
        String::from_utf8_lossy(&rep.stderr)
    );

    // 5. Gate
    let gate = run_cli(&["gate", ws_str]);
    assert_eq!(
        gate.status.code(),
        Some(0),
        "gate stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&gate.stdout),
        String::from_utf8_lossy(&gate.stderr)
    );
    let gate_val = parse_stdout_json(&gate);
    assert_eq!(gate_val["passed"], true);

    // 6. Diff matching vs mismatched (outcome exit 1, NOT error envelope!)
    let cassette = ws.join("cassettes/captured.cassette.jsonl");
    let cassette_str = cassette.to_str().unwrap();
    let diff_ok = run_cli(&["diff", cassette_str, cassette_str]);
    assert_eq!(diff_ok.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&diff_ok)["matched"], true);

    let mutated = tmp.join("mutated.cassette.jsonl");
    let original_text = fs::read_to_string(&cassette).unwrap();
    let mutated_text = original_text.replacen("\"GET\"", "\"POST\"", 1);
    fs::write(&mutated, mutated_text).unwrap();

    let diff_fail = run_cli(&["diff", cassette_str, mutated.to_str().unwrap()]);
    assert_eq!(diff_fail.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&diff_fail.stderr).trim().is_empty(),
        "diff outcome 1 must not emit an error envelope on stderr"
    );
    let diff_val = parse_stdout_json(&diff_fail);
    assert_eq!(diff_val["matched"], false);
    assert!(!diff_val["findings"].as_array().unwrap().is_empty());

    // 7. Score --strict on own schema & skill-lint on repo SKILL.md
    let own_schema_path = tmp.join("own-schema.json");
    let own_schema = run_cli(&["schema"]);
    fs::write(&own_schema_path, &own_schema.stdout).unwrap();

    let score_out = run_cli(&["score", own_schema_path.to_str().unwrap(), "--strict"]);
    assert_eq!(score_out.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&score_out)["score"], 100);

    let skill_out = run_cli(&[
        "skill-lint",
        "skills/cli-anything/SKILL.md",
        "--schema",
        own_schema_path.to_str().unwrap(),
    ]);
    assert_eq!(
        skill_out.status.code(),
        Some(0),
        "skill-lint stdout: {}",
        String::from_utf8_lossy(&skill_out.stdout)
    );
    assert_eq!(parse_stdout_json(&skill_out)["passed"], true);

    // 8. Obligations & Selftest
    let obs = run_cli(&["obligations", ws_str]);
    assert_eq!(obs.status.code(), Some(0));

    let self_out = run_cli(&["selftest"]);
    assert_eq!(self_out.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&self_out)["passed"], true);

    let _ = fs::remove_dir_all(&tmp);
}
