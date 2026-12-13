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

#[test]
fn score_binary_passes_on_cli_anything_itself() {
    let out = run_cli(&["score", "--binary", bin(), "--strict"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "score --binary stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let val = parse_stdout_json(&out);
    assert_eq!(val["passed"], true);
    assert_eq!(val["static_score"], 100);
    assert_eq!(val["runtime_score"], 100);
    assert_eq!(val["overall_score"], 100);
}

#[test]
fn r4_to_r6_commands_and_read_only_guards() {
    let tmp = unique_temp_dir("r4r6");
    let ws = tmp.join("ws");
    let ws_str = ws.to_str().unwrap();

    // Synthesize + generate baseline workspace
    let syn = run_cli(&[
        "synthesize",
        "fixtures/sample-todo.har",
        "--name",
        "todo-cli",
        "--out",
        ws_str,
    ]);
    assert_eq!(syn.status.code(), Some(0));
    let gen_out = run_cli(&["generate", ws_str]);
    assert_eq!(gen_out.status.code(), Some(0));

    // 1. Rules add/list + --read-only guard
    let ro_rule = run_cli(&["--read-only", "rules", "add", ws_str, "blocked rule"]);
    assert_stderr_error_envelope(&ro_rule, "policy_denied", 10);

    let add_rule = run_cli(&["rules", "add", ws_str, "always prefer cursor pagination"]);
    assert_eq!(add_rule.status.code(), Some(0));
    let list_rules = run_cli(&["rules", "list", ws_str]);
    assert_eq!(list_rules.status.code(), Some(0));
    let rules_val = parse_stdout_json(&list_rules);
    assert_eq!(rules_val.as_array().unwrap().len(), 1);

    // 2. Refine + --read-only guard
    let ro_ref = run_cli(&[
        "--read-only",
        "refine",
        ws_str,
        "fixtures/sample-todo.har",
    ]);
    assert_stderr_error_envelope(&ro_ref, "policy_denied", 10);

    let ref_out = run_cli(&["refine", ws_str, "fixtures/sample-todo.har"]);
    assert_eq!(
        ref_out.status.code(),
        Some(0),
        "refine stderr: {}",
        String::from_utf8_lossy(&ref_out.stderr)
    );
    let ref_val = parse_stdout_json(&ref_out);
    assert_eq!(ref_val["rules_preserved"], 1);

    // 3. Drift: baseline match (exit 0) and mutated candidate (exit 1)
    let drift_ok = run_cli(&["drift", ws_str]);
    assert_eq!(
        drift_ok.status.code(),
        Some(0),
        "drift stderr: {}",
        String::from_utf8_lossy(&drift_ok.stderr)
    );
    assert_eq!(parse_stdout_json(&drift_ok)["has_drift"], false);

    let cassette = ws.join("cassettes/captured.cassette.jsonl");
    let mutated = tmp.join("drift-candidate.cassette.jsonl");
    let orig = fs::read_to_string(&cassette).unwrap();
    fs::write(&mutated, orig.replacen("\"GET\"", "\"POST\"", 1)).unwrap();

    let drift_bad = run_cli(&["drift", ws_str, "--candidate", mutated.to_str().unwrap()]);
    assert_eq!(drift_bad.status.code(), Some(1));
    assert_eq!(parse_stdout_json(&drift_bad)["has_drift"], true);

    // 4. Skill-eval
    let eval_out = run_cli(&["skill-eval", ws_str]);
    assert_eq!(
        eval_out.status.code(),
        Some(0),
        "skill-eval stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&eval_out.stdout),
        String::from_utf8_lossy(&eval_out.stderr)
    );
    assert_eq!(parse_stdout_json(&eval_out)["passed"], true);

    // 5. Setup (--dry-run allowed under --read-only; real install blocked under --read-only)
    let dest = tmp.join("agent-dest");
    let dest_str = dest.to_str().unwrap();
    let setup_dry = run_cli(&[
        "--read-only",
        "setup",
        "skills/cli-anything",
        "--dest",
        dest_str,
        "--clients",
        "claude-code,codex",
        "--dry-run",
    ]);
    assert_eq!(setup_dry.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&setup_dry)["dry_run"], true);

    let setup_ro = run_cli(&[
        "--read-only",
        "setup",
        "skills/cli-anything",
        "--dest",
        dest_str,
        "--clients",
        "claude-code",
    ]);
    assert_stderr_error_envelope(&setup_ro, "policy_denied", 10);

    let setup_ok = run_cli(&[
        "setup",
        "skills/cli-anything",
        "--dest",
        dest_str,
        "--clients",
        "claude-code,cursor",
    ]);
    assert_eq!(setup_ok.status.code(), Some(0));
    assert!(dest.join(".claude/skills/cli-anything/SKILL.md").is_file());
    assert!(dest.join(".cursor/rules/cli-anything.mdc").is_file());

    // 6. Plugins list
    let plugins = run_cli(&["plugins", "list", ws_str]);
    assert_eq!(plugins.status.code(), Some(0));
    assert!(parse_stdout_json(&plugins)["plugins"].is_array());

    // 7. Dist + --read-only guard
    let dist_ro = run_cli(&["--read-only", "dist", ws_str]);
    assert_stderr_error_envelope(&dist_ro, "policy_denied", 10);

    let dist_ok = run_cli(&["dist", ws_str]);
    assert_eq!(
        dist_ok.status.code(),
        Some(0),
        "dist stderr: {}",
        String::from_utf8_lossy(&dist_ok.stderr)
    );
    assert!(
        parse_stdout_json(&dist_ok)["files_written"]
            .as_array()
            .unwrap()
            .len()
            >= 5
    );

    // 8. Capture PCAP + --read-only guard
    let pcap_path = tmp.join("sample.pcap");
    let pcap_bytes = cli_anything_wire::build_synthetic_pcap_for_http(
        b"GET /v1/health HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}",
    );
    fs::write(&pcap_path, pcap_bytes).unwrap();
    let pcap_ws = tmp.join("pcap-ws");

    let pcap_ro = run_cli(&[
        "--read-only",
        "capture",
        "pcap",
        pcap_path.to_str().unwrap(),
        "--name",
        "pcap-cli",
        "--out",
        pcap_ws.to_str().unwrap(),
    ]);
    assert_stderr_error_envelope(&pcap_ro, "policy_denied", 10);

    let pcap_ok = run_cli(&[
        "capture",
        "pcap",
        pcap_path.to_str().unwrap(),
        "--name",
        "pcap-cli",
        "--out",
        pcap_ws.to_str().unwrap(),
    ]);
    assert_eq!(
        pcap_ok.status.code(),
        Some(0),
        "capture pcap stderr: {}",
        String::from_utf8_lossy(&pcap_ok.stderr)
    );

    // 9. Shadow compare on GET-only PCAP workspace using two local ReplayServers
    let pcap_cassette = cli_anything_wire::load_cassette_jsonl(
        &pcap_ws.join("cassettes/captured.cassette.jsonl"),
    )
    .unwrap();
    let primary_srv = cli_anything_wire::ReplayServer::new(pcap_cassette.clone())
        .start()
        .unwrap();
    let candidate_srv = cli_anything_wire::ReplayServer::new(pcap_cassette)
        .start()
        .unwrap();

    let shadow_ok = run_cli(&[
        "shadow",
        pcap_ws.to_str().unwrap(),
        "--primary",
        &primary_srv.base_url(),
        "--candidate",
        &candidate_srv.base_url(),
    ]);
    assert_eq!(
        shadow_ok.status.code(),
        Some(0),
        "shadow stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&shadow_ok.stdout),
        String::from_utf8_lossy(&shadow_ok.stderr)
    );
    assert_eq!(parse_stdout_json(&shadow_ok)["matched"], 1);
    primary_srv.shutdown();
    candidate_srv.shutdown();

    // 10. Obligations check & waive --read-only guard
    let obs_waive_ro = run_cli(&[
        "--read-only",
        "obligations",
        "waive",
        ws_str,
        "OBL-1",
        "--reason",
        "test",
    ]);
    assert_stderr_error_envelope(&obs_waive_ro, "policy_denied", 10);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cdp_proxy_agent_refine_chaos_plugins_verify_and_registry_build() {
    let tmp = unique_temp_dir("r5r6");
    let ws = tmp.join("ws");
    let ws_str = ws.to_str().unwrap();

    // Synthesize + generate baseline workspace
    let syn = run_cli(&[
        "synthesize",
        "fixtures/sample-todo.har",
        "--name",
        "todo-cli",
        "--out",
        ws_str,
    ]);
    assert_eq!(syn.status.code(), Some(0));
    let gen_out = run_cli(&["generate", ws_str]);
    assert_eq!(gen_out.status.code(), Some(0));

    // 1. Replay --chaos
    let chaos = run_cli(&["replay", ws_str, "--chaos"]);
    assert_eq!(
        chaos.status.code(),
        Some(0),
        "replay --chaos stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&chaos.stdout),
        String::from_utf8_lossy(&chaos.stderr)
    );
    assert_eq!(parse_stdout_json(&chaos)["passed"], true);

    // 2. Refine without input or --agent -> usage error (exit 2)
    let bad_refine = run_cli(&["refine", ws_str]);
    assert_stderr_error_envelope(&bad_refine, "usage", 2);

    // 3. Refine --agent (passing deterministic command)
    let agent_cmd = if cfg!(windows) { "exit /b 0" } else { "true" };
    let agent_ref = run_cli(&["refine", ws_str, "--agent", agent_cmd, "--rounds", "2"]);
    assert_eq!(
        agent_ref.status.code(),
        Some(0),
        "refine --agent stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&agent_ref.stdout),
        String::from_utf8_lossy(&agent_ref.stderr)
    );
    let agent_val = parse_stdout_json(&agent_ref);
    assert_eq!(agent_val["passed"], true);
    assert_eq!(agent_val["rounds_run"], 1);

    // 4. Plugins verify
    let pv = run_cli(&["plugins", "verify", ws_str]);
    assert_eq!(
        pv.status.code(),
        Some(0),
        "plugins verify stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pv.stdout),
        String::from_utf8_lossy(&pv.stderr)
    );
    assert_eq!(parse_stdout_json(&pv)["passed"], true);

    // 5. Registry build + --read-only guard
    let reg_out = tmp.join("registry.json");
    let reg_ro = run_cli(&[
        "--read-only",
        "registry",
        "build",
        "--out",
        reg_out.to_str().unwrap(),
        ws_str,
    ]);
    assert_stderr_error_envelope(&reg_ro, "policy_denied", 10);

    let reg_ok = run_cli(&[
        "registry",
        "build",
        "--out",
        reg_out.to_str().unwrap(),
        ws_str,
    ]);
    assert_eq!(
        reg_ok.status.code(),
        Some(0),
        "registry build stderr: {}",
        String::from_utf8_lossy(&reg_ok.stderr)
    );
    let reg_val = parse_stdout_json(&reg_ok);
    assert_eq!(reg_val["entries_count"], 1);
    assert!(reg_out.is_file());

    // 6. Capture CDP + --read-only guard
    let cdp_path = tmp.join("session.cdp.ndjson");
    let cdp_ndjson = concat!(
        r#"{"method":"Network.requestWillBeSent","params":{"requestId":"r1","timestamp":1.0,"request":{"url":"https://api.example.test/v1/items","method":"GET","headers":{"Accept":"application/json"}}}}"#,
        "\n",
        r#"{"method":"Network.responseReceived","params":{"requestId":"r1","timestamp":1.1,"response":{"url":"https://api.example.test/v1/items","status":200,"protocol":"http/1.1","mimeType":"application/json","headers":{"Content-Type":"application/json"},"body":"{\"items\":[]}"}}}"#,
        "\n"
    );
    fs::write(&cdp_path, cdp_ndjson).unwrap();
    let cdp_ws = tmp.join("cdp-ws");

    let cdp_ro = run_cli(&[
        "--read-only",
        "capture",
        "cdp",
        cdp_path.to_str().unwrap(),
        "--name",
        "cdp-cli",
        "--out",
        cdp_ws.to_str().unwrap(),
    ]);
    assert_stderr_error_envelope(&cdp_ro, "policy_denied", 10);

    let cdp_ok = run_cli(&[
        "capture",
        "cdp",
        cdp_path.to_str().unwrap(),
        "--name",
        "cdp-cli",
        "--out",
        cdp_ws.to_str().unwrap(),
    ]);
    assert_eq!(
        cdp_ok.status.code(),
        Some(0),
        "capture cdp stderr: {}",
        String::from_utf8_lossy(&cdp_ok.stderr)
    );
    assert_eq!(parse_stdout_json(&cdp_ok)["cli_name"], "cdp-cli");

    // 7. Capture proxy --read-only guard
    let proxy_ws = tmp.join("proxy-ws");
    let proxy_ro = run_cli(&[
        "--read-only",
        "capture",
        "proxy",
        "--upstream",
        "http://127.0.0.1:1",
        "--listen",
        "127.0.0.1:0",
        "--max-requests",
        "1",
        "--name",
        "proxy-cli",
        "--out",
        proxy_ws.to_str().unwrap(),
    ]);
    assert_stderr_error_envelope(&proxy_ro, "policy_denied", 10);

    // 8. Capture browser --read-only guard
    let browser_ws = tmp.join("browser-ws");
    let browser_ro = run_cli(&[
        "--read-only",
        "capture",
        "browser",
        "ws://127.0.0.1:9222/devtools/page/test",
        "--name",
        "browser-cli",
        "--out",
        browser_ws.to_str().unwrap(),
    ]);
    assert_stderr_error_envelope(&browser_ro, "policy_denied", 10);

    // 9. Capture dev-ca + --read-only guard
    let dev_ca_ws = tmp.join("dev-ca-ws");
    let dev_ca_ro = run_cli(&[
        "--read-only",
        "capture",
        "dev-ca",
        dev_ca_ws.to_str().unwrap(),
    ]);
    assert_stderr_error_envelope(&dev_ca_ro, "policy_denied", 10);
    assert!(!dev_ca_ws.join("state/dev-ca.crt").exists());

    let dev_ca_ok = run_cli(&[
        "capture",
        "dev-ca",
        dev_ca_ws.to_str().unwrap(),
        "--common-name",
        "cli-anything Test Dev CA",
    ]);
    assert_eq!(
        dev_ca_ok.status.code(),
        Some(0),
        "capture dev-ca stderr: {}",
        String::from_utf8_lossy(&dev_ca_ok.stderr)
    );
    let dev_ca_val = parse_stdout_json(&dev_ca_ok);
    assert_eq!(dev_ca_val["common_name"], "cli-anything Test Dev CA");
    let cert_path = PathBuf::from(dev_ca_val["cert_path"].as_str().unwrap());
    let key_path = PathBuf::from(dev_ca_val["key_path"].as_str().unwrap());
    assert!(cert_path.is_file(), "expected dev-ca.crt at {}", cert_path.display());
    assert!(key_path.is_file(), "expected dev-ca.key at {}", key_path.display());
    let cert_pem = fs::read_to_string(&cert_path).unwrap();
    assert!(cert_pem.contains("BEGIN CERTIFICATE"));

    let _ = fs::remove_dir_all(&tmp);
}

