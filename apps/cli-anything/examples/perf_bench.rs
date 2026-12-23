#![forbid(unsafe_code)]

//! Reproducible performance benchmark & logarithmic scaling harness for `cli-anything`.
//!
//! Run full baseline + scaling suite:
//!   cargo run --release --example perf_bench -- --scale --json > benches/results/baseline.json
//!
//! Run a single workload (for `valgrind --tool=callgrind` or `strace -c` profiling):
//!   cargo run --release --example perf_bench -- --only wire_diff

use cli_anything_codegen::{SkillBudget, generate_workspace_artifacts, lint_skill};
use cli_anything_engine::{generate_for_workspace, run_workspace_gate, synthesize_workspace};
use cli_anything_evidence::EvidenceId;
use cli_anything_inspect::{
    WebFetcher, WebFrontendOptions, WebResponse, inspect_native_binary_bytes,
    synthesize_from_web_url_with,
};
use cli_anything_ir::{
    AuthFlow, Cardinality, ContentEncoding, Effects, EndpointSpec, FieldType, OrderedHeader,
    OutputField, OutputKind, ParamLocation, ParamSpec, PolicyMode, TargetKind, TargetSpec,
    TransportProtocol, WireBody, WireExchange, WireRequest, WireResponse,
    compile_target_to_clispec, validate_clispec,
};
use cli_anything_wire::redact::{
    redact as redact_secrets, scan_for_unredacted_secrets, scrub_privacy_text,
};
use cli_anything_wire::{NormalizerConfig, diff_exchanges, recover_exchange_rules};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

struct BenchStats {
    name: &'static str,
    unit: &'static str,
    scale_n: u64,
    samples: usize,
    min_ns: u64,
    p50_ns: u64,
    p90_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    max_ns: u64,
    mean_ns: f64,
    stddev_ns: f64,
    ns_per_unit: f64,
    units_per_sec: f64,
    peak_rss_kib: u64,
}

impl BenchStats {
    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "unit": self.unit,
            "scale_n": self.scale_n,
            "samples": self.samples,
            "min_ns": self.min_ns,
            "p50_ns": self.p50_ns,
            "p90_ns": self.p90_ns,
            "p95_ns": self.p95_ns,
            "p99_ns": self.p99_ns,
            "max_ns": self.max_ns,
            "mean_ns": self.mean_ns,
            "stddev_ns": self.stddev_ns,
            "ns_per_unit": self.ns_per_unit,
            "units_per_sec": self.units_per_sec,
            "peak_rss_kib": self.peak_rss_kib,
        })
    }
}

fn read_peak_rss_kib() -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let trimmed = rest.trim().trim_end_matches("kB").trim();
            if let Ok(v) = trimmed.parse::<u64>() {
                return v;
            }
        }
    }
    0
}

fn percentile_sorted(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn measure<F, R>(
    name: &'static str,
    unit: &'static str,
    scale_n: u64,
    warmup: usize,
    samples: usize,
    mut f: F,
) -> BenchStats
where
    F: FnMut() -> R,
{
    for _ in 0..warmup {
        let _ = black_box(f());
    }
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        let _ = black_box(f());
        let dt = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
        times.push(dt);
    }
    times.sort_unstable();
    let n_f = times.len().max(1) as f64;
    let sum: f64 = times.iter().map(|&x| x as f64).sum();
    let mean = sum / n_f;
    let var: f64 = times
        .iter()
        .map(|&x| {
            let d = x as f64 - mean;
            d * d
        })
        .sum::<f64>()
        / n_f;
    let p50 = percentile_sorted(&times, 0.50);
    let scale_f = scale_n.max(1) as f64;
    let ns_per_unit = p50 as f64 / scale_f;
    let units_per_sec = if p50 > 0 {
        scale_f * 1_000_000_000.0 / p50 as f64
    } else {
        0.0
    };
    BenchStats {
        name,
        unit,
        scale_n,
        samples: times.len(),
        min_ns: times.first().copied().unwrap_or(0),
        p50_ns: p50,
        p90_ns: percentile_sorted(&times, 0.90),
        p95_ns: percentile_sorted(&times, 0.95),
        p99_ns: percentile_sorted(&times, 0.99),
        max_ns: times.last().copied().unwrap_or(0),
        mean_ns: mean,
        stddev_ns: var.sqrt(),
        ns_per_unit,
        units_per_sec,
        peak_rss_kib: read_peak_rss_kib(),
    }
}

// ---------------------------------------------------------------------------
// Synthetic Deterministic Fixture Builders
// ---------------------------------------------------------------------------

fn make_diff_exchanges(
    field_count: usize,
    header_count: usize,
) -> (Vec<WireExchange>, NormalizerConfig) {
    let mut map = serde_json::Map::with_capacity(field_count);
    for i in 0..field_count {
        let val = match i % 4 {
            0 => Value::String(format!("550e8400-e29b-41d4-a716-{i:012}")),
            1 => Value::String("2026-12-22T12:34:56.789Z".to_string()),
            2 => Value::String(format!("item_value_{i}_trace_id_9999")),
            _ => Value::String(format!("static_label_{i}")),
        };
        map.insert(format!("field_{i:04}"), val);
    }
    let mut headers = Vec::with_capacity(header_count);
    for h in 0..header_count {
        headers.push(OrderedHeader {
            name: format!("X-Custom-Header-{h:02}"),
            value: format!("val-{h}-550e8400-e29b-41d4-a716-446655440000"),
        });
    }
    let body = WireBody::Json {
        value: Value::Object(map),
        raw: None,
    };
    let ex = WireExchange {
        id: "ex_0001".to_string(),
        evidence_id: None,
        captured_at: None,
        request: WireRequest {
            method: "POST".to_string(),
            url: "https://api.bench.example/v1/items?page=1&limit=50".to_string(),
            protocol: TransportProtocol::Http11,
            headers: headers.clone(),
            content_encoding: ContentEncoding::Identity,
            body: body.clone(),
        },
        response: WireResponse {
            status: 200,
            protocol: TransportProtocol::Http11,
            headers,
            content_encoding: ContentEncoding::Identity,
            body,
            stream_frames: vec![],
        },
        redactions: vec![],
        volatile_pointers: vec![],
    };
    let cfg = NormalizerConfig {
        custom_regexes: vec![
            (r"trace_id_\d+".to_string(), "<TRACE>".to_string()),
            (r"val-\d+".to_string(), "<VAL>".to_string()),
        ],
        ..Default::default()
    };
    (vec![ex], cfg)
}

fn make_redact_corpus(target_bytes: usize) -> String {
    let clean_chunk = "GET /api/v2/projects/alpha/items?page=2 HTTP/1.1\nHost: api.example.com\nAccept: application/json\nUser-Agent: cli-anything-bench/0.5\n{\"id\":42,\"name\":\"widget\",\"status\":\"active\",\"tags\":[\"rust\",\"cli\",\"wire\"]}\n";
    let synth_jwt = [
        "eyJ",
        "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkJlbmNoIn0.",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    ]
    .concat();
    let synth_aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    let secret_chunk = format!(
        "Authorization: Bearer {synth_jwt}\nX-Key: {synth_aws}\nHome: /home/antigravity/work/file.txt\nEmail: user@example.com\n"
    );
    let mut out = String::with_capacity(target_bytes + 512);
    let mut idx = 0usize;
    while out.len() < target_bytes {
        if idx % 20 == 19 {
            out.push_str(&secret_chunk);
        } else {
            out.push_str(clean_chunk);
        }
        idx += 1;
    }
    out.truncate(target_bytes);
    out
}

fn make_symbolic_exchanges(field_count: usize) -> Vec<WireExchange> {
    let mut exs = Vec::with_capacity(3);
    for step in 0..3usize {
        let mut resp_map = serde_json::Map::with_capacity(field_count);
        let mut req_map = serde_json::Map::with_capacity(field_count);
        for i in 0..field_count {
            resp_map.insert(
                format!("resp_k_{i:03}"),
                Value::String(format!("token_step_{step}_field_{i}")),
            );
            req_map.insert(
                format!("req_k_{i:03}"),
                if i == 0 && step > 0 {
                    Value::String(format!("token_step_{}_field_0", step - 1))
                } else {
                    Value::String(format!("unrelated_req_{step}_{i}"))
                },
            );
        }
        exs.push(WireExchange {
            id: format!("sym_{step}"),
            evidence_id: None,
            captured_at: None,
            request: WireRequest {
                method: "POST".to_string(),
                url: format!("https://api.bench.example/v1/step/{step}"),
                protocol: TransportProtocol::Http11,
                headers: vec![OrderedHeader {
                    name: "Content-Type".to_string(),
                    value: "application/json".to_string(),
                }],
                content_encoding: ContentEncoding::Identity,
                body: WireBody::Json {
                    value: Value::Object(req_map),
                    raw: None,
                },
            },
            response: WireResponse {
                status: 200,
                protocol: TransportProtocol::Http11,
                headers: vec![OrderedHeader {
                    name: "Content-Type".to_string(),
                    value: "application/json".to_string(),
                }],
                content_encoding: ContentEncoding::Identity,
                body: WireBody::Json {
                    value: Value::Object(resp_map),
                    raw: None,
                },
                stream_frames: vec![],
            },
            redactions: vec![],
            volatile_pointers: vec![],
        });
    }
    exs
}

struct MockWebFetcher {
    pages: BTreeMap<String, (u16, String, String)>,
}

impl WebFetcher for MockWebFetcher {
    fn fetch(
        &self,
        url: &str,
        _accept: Option<&str>,
        _max_bytes: usize,
        _timeout_secs: u64,
    ) -> Result<WebResponse, cli_anything_evidence::ToolError> {
        if let Some((status, ctype, body)) = self.pages.get(url) {
            return Ok(WebResponse {
                url: url.to_string(),
                status: *status,
                content_type: Some(ctype.clone()),
                body: body.clone(),
            });
        }
        Ok(WebResponse {
            url: url.to_string(),
            status: 404,
            content_type: Some("text/plain".to_string()),
            body: String::new(),
        })
    }
}

fn make_js_bundle_fetcher(target_bytes: usize) -> MockWebFetcher {
    let mut html = String::from(
        r#"<!doctype html><html><head><script type="module" src="/assets/app.js"></script></head><body>"#,
    );
    for c in 0..12 {
        html.push_str(&format!(
            r#"<script>self.__next_f.push([1,"chunk_{c}:/api/v2/items/{c}/details"])</script>"#
        ));
    }
    html.push_str("</body></html>");

    let mut js = String::with_capacity(target_bytes + 1024);
    js.push_str("const API_BASE = '/api/v2';\n");
    let mut fn_idx = 0usize;
    while js.len() < target_bytes {
        js.push_str(&format!(
            "export function fetchItem{fn_idx}(id, limit) {{ const cfg = {{ a: 1, b: 2, c: 3, d: 'x', e: id, f: limit }}; return fetch(`/api/v2/resource{fn_idx}/${{id}}?limit=${{limit}}`, {{ method: 'GET', headers: {{ Authorization: 'Bearer ' + token }} }}); }}\n",
            fn_idx = fn_idx % 25
        ));
        fn_idx += 1;
    }
    js.truncate(target_bytes.max(128));
    // Ensure syntactically valid tail by trimming to last newline.
    if let Some(pos) = js.rfind('\n') {
        js.truncate(pos + 1);
    }

    let mut pages = BTreeMap::new();
    pages.insert(
        "https://app.bench.example/".to_string(),
        (200, "text/html".to_string(), html),
    );
    pages.insert(
        "https://app.bench.example/assets/app.js".to_string(),
        (200, "application/javascript".to_string(), js),
    );
    MockWebFetcher { pages }
}

fn make_native_elf_bytes(target_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(target_bytes.max(64));
    // Minimal ELF64 magic header
    buf.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    buf.resize(64, 0);
    let strings: &[&[u8]] = &[
        b"https://api.nativebench.example/v1/users\0",
        b"https://api.nativebench.example/v1/projects\0",
        b"/api/v1/health\0",
        b"/api/v1/metrics\0",
        b"Authorization: Bearer \0",
        b"x-api-key\0",
        b"normal_symbol_name_in_rodata_section_12345\0",
        b"another_diagnostic_message_for_scanner_benchmark_padding_data\0",
    ];
    let mut i = 0usize;
    while buf.len() < target_bytes {
        let s = strings[i % strings.len()];
        buf.extend_from_slice(s);
        buf.extend_from_slice(&[0u8; 8]);
        i += 1;
    }
    buf.truncate(target_bytes.max(64));
    buf
}

fn make_target_spec(endpoint_count: usize) -> TargetSpec {
    let mut endpoints = Vec::with_capacity(endpoint_count);
    for i in 0..endpoint_count {
        let group = format!("grp{}", i % 10);
        let action = format!("op{i}");
        let is_post = i % 3 == 0;
        endpoints.push(EndpointSpec {
            command_path: format!("{group} {action}"),
            description: format!("Perform {action} on {group} resource"),
            method: if is_post { "POST" } else { "GET" }.to_string(),
            path_template: format!("/v1/{group}/{{item_id}}/{action}"),
            effects: if is_post {
                Effects::NonIdempotent
            } else {
                Effects::ReadOnly
            },
            output_kind: OutputKind::Data,
            cardinality: Some(if is_post {
                Cardinality::Single
            } else {
                Cardinality::Bounded
            }),
            pagination: None,
            destructive: false,
            idempotency_header: None,
            static_headers: vec![],
            params: vec![
                ParamSpec {
                    name: "item_id".to_string(),
                    cli_flag: "item-id".to_string(),
                    location: ParamLocation::Path,
                    required: true,
                    param_type: "string".to_string(),
                    description: Some("Target item identifier".to_string()),
                    default: None,
                },
                ParamSpec {
                    name: "limit".to_string(),
                    cli_flag: "limit".to_string(),
                    location: ParamLocation::Query,
                    required: false,
                    param_type: "integer".to_string(),
                    description: Some("Maximum rows to return".to_string()),
                    default: Some(json!(20)),
                },
            ],
            output_fields: vec![
                OutputField {
                    name: "id".to_string(),
                    field_type: FieldType::String,
                    nullable: false,
                    enum_values: vec![],
                    items: None,
                    fields: None,
                },
                OutputField {
                    name: "name".to_string(),
                    field_type: FieldType::String,
                    nullable: false,
                    enum_values: vec![],
                    items: None,
                    fields: None,
                },
                OutputField {
                    name: "status".to_string(),
                    field_type: FieldType::String,
                    nullable: false,
                    enum_values: vec![],
                    items: None,
                    fields: None,
                },
            ],
            media_type: Some("application/json".to_string()),
            evidence_ids: vec![EvidenceId::from_material(
                "spec",
                "bench",
                format!("ep_{i:04}").as_bytes(),
            )],
        });
    }
    TargetSpec {
        schema_version: 1,
        cli_name: "bench-cli".to_string(),
        version: "0.1.0".to_string(),
        description: "Deterministic benchmark CLI target".to_string(),
        kind: TargetKind::Spec,
        policy: PolicyMode::CleanRoom,
        base_url: "https://api.bench.example".to_string(),
        extra_origins: vec![],
        auth: AuthFlow::BearerToken {
            env_var: "BENCH_CLI_TOKEN".to_string(),
            refresh_url: None,
        },
        auth_alternatives: vec![],
        endpoints,
        unknowns: vec![],
    }
}

fn make_har_json(entry_count: usize) -> String {
    let mut entries = Vec::with_capacity(entry_count);
    for i in 0..entry_count {
        entries.push(json!({
            "startedDateTime": "2026-12-22T00:00:00.000Z",
            "time": 10,
            "request": {
                "method": if i % 4 == 0 { "POST" } else { "GET" },
                "url": format!("https://api.bench.example/v1/items/{i}?limit=20"),
                "httpVersion": "HTTP/1.1",
                "headers": [
                    {"name": "Accept", "value": "application/json"},
                    {"name": "Authorization", "value": "Bearer bench_tok_secret_1234567890"}
                ],
                "queryString": [{"name": "limit", "value": "20"}],
                "cookies": [],
                "headersSize": -1,
                "bodySize": -1
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "httpVersion": "HTTP/1.1",
                "headers": [
                    {"name": "Content-Type", "value": "application/json"}
                ],
                "cookies": [],
                "content": {
                    "size": 42,
                    "mimeType": "application/json",
                    "text": format!("{{\"id\":{i},\"name\":\"item-{i}\",\"ok\":true}}")
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": 42
            },
            "cache": {},
            "timings": {"send": 0, "wait": 10, "receive": 0}
        }));
    }
    serde_json::to_string(&json!({
        "log": {
            "version": "1.2",
            "creator": {"name": "perf_bench", "version": "0.5.0"},
            "entries": entries
        }
    }))
    .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Scaling Projection Helper (1 -> 100B, 12 powers of 10)
// ---------------------------------------------------------------------------

fn build_12_step_table(
    workload: &str,
    unit: &str,
    complexity_model: &str,
    measured: &[(u64, BenchStats)],
    max_supported: Option<(u64, &'static str)>,
) -> Value {
    // Fit log(p50_ns) = a + b * log(n) on the largest measured points (n >= 100 where available)
    let fit_pts: Vec<(f64, f64)> = measured
        .iter()
        .filter(|(n, s)| *n >= 10 && s.p50_ns > 0)
        .map(|(n, s)| ((*n as f64).ln(), (s.p50_ns as f64).ln()))
        .collect();
    let (slope, intercept) = if fit_pts.len() >= 2 {
        let m = fit_pts.len() as f64;
        let sx: f64 = fit_pts.iter().map(|(x, _)| *x).sum();
        let sy: f64 = fit_pts.iter().map(|(_, y)| *y).sum();
        let sxx: f64 = fit_pts.iter().map(|(x, _)| x * x).sum();
        let sxy: f64 = fit_pts.iter().map(|(x, y)| x * y).sum();
        let denom = m * sxx - sx * sx;
        if denom.abs() > 1e-9 {
            let b = (m * sxy - sx * sy) / denom;
            let a = (sy - b * sx) / m;
            (b, a)
        } else {
            (1.0, 0.0)
        }
    } else {
        (1.0, 0.0)
    };

    let mut rows = Vec::with_capacity(12);
    for exp in 0u32..=11u32 {
        let n = 10u64.pow(exp);
        if let Some((_, st)) = measured.iter().find(|(mn, _)| *mn == n) {
            rows.push(json!({
                "scale": n,
                "label": "M",
                "p50_ns": st.p50_ns,
                "p95_ns": st.p95_ns,
                "ns_per_unit": st.ns_per_unit,
                "units_per_sec": st.units_per_sec,
                "peak_rss_kib": st.peak_rss_kib,
                "samples": st.samples,
            }));
        } else if let Some((cap, reason)) = max_supported
            && n > cap
        {
            rows.push(json!({
                "scale": n,
                "label": "N/A",
                "reason": reason,
            }));
        } else if fit_pts.len() >= 2 && n > 1 {
            let proj_ns = (intercept + slope * (n as f64).ln()).exp();
            let ns_per_unit = proj_ns / (n as f64);
            let units_per_sec = if proj_ns > 0.0 {
                (n as f64) * 1_000_000_000.0 / proj_ns
            } else {
                0.0
            };
            rows.push(json!({
                "scale": n,
                "label": "P",
                "p50_ns": proj_ns,
                "ns_per_unit": ns_per_unit,
                "units_per_sec": units_per_sec,
            }));
        } else {
            rows.push(json!({
                "scale": n,
                "label": "N/A",
                "reason": "below minimum meaningful input size",
            }));
        }
    }

    json!({
        "workload": workload,
        "unit": unit,
        "expected_complexity": complexity_model,
        "fitted_exponent": (slope * 1000.0).round() / 1000.0,
        "rows": rows,
    })
}

fn run_core_benchmarks(only: Option<&str>) -> Vec<BenchStats> {
    let mut results = Vec::new();
    let want = |name: &str| only.is_none_or(|o| o == name);

    if want("wire_diff") {
        let (exs, cfg) = make_diff_exchanges(200, 20);
        results.push(measure("wire_diff", "json_fields", 200, 3, 25, || {
            diff_exchanges(&exs, &exs, &cfg)
        }));
    }

    if want("wire_redact_scan") {
        let corpus = make_redact_corpus(100_000);
        results.push(measure("wire_redact_scan", "bytes", 100_000, 3, 25, || {
            let r = redact_secrets(&corpus);
            let s = scrub_privacy_text(&r, Some("/home/antigravity"));
            let hits = scan_for_unredacted_secrets(&s);
            (s.len(), hits.len())
        }));
    }

    if want("wire_symbolic") {
        let exs = make_symbolic_exchanges(40);
        results.push(measure("wire_symbolic", "fields_per_exchange", 40, 2, 15, || {
            recover_exchange_rules(&exs).len()
        }));
    }

    if want("inspect_js_bundle") {
        let fetcher = make_js_bundle_fetcher(200_000);
        let opts = WebFrontendOptions::default();
        results.push(measure(
            "inspect_js_bundle",
            "bytes",
            200_000,
            2,
            15,
            || {
                synthesize_from_web_url_with(
                    "bench-web",
                    "https://app.bench.example/",
                    &opts,
                    PolicyMode::CleanRoom,
                    &fetcher,
                )
                .map(|b| b.target.endpoints.len())
                .unwrap_or(0)
            },
        ));
    }

    if want("inspect_native_elf") {
        let elf = make_native_elf_bytes(1_000_000);
        results.push(measure(
            "inspect_native_elf",
            "bytes",
            1_000_000,
            2,
            15,
            || {
                inspect_native_binary_bytes("bench.elf", &elf, PolicyMode::AuthorizedDeep)
                    .map(|r| r.endpoints.len())
                    .unwrap_or(0)
            },
        ));
    }

    if want("codegen_and_lint") {
        let target = make_target_spec(100);
        let tmp_base = std::env::temp_dir().join("cli_anything_perf_codegen");
        let _ = std::fs::remove_dir_all(&tmp_base);
        let _ = std::fs::create_dir_all(&tmp_base);
        results.push(measure(
            "codegen_and_lint",
            "endpoints",
            100,
            2,
            15,
            || {
                let spec = compile_target_to_clispec(&target);
                let conf = validate_clispec(&spec);
                let gen_out = generate_workspace_artifacts(&target, &tmp_base).ok();
                let skill_ok = gen_out
                    .as_ref()
                    .and_then(|g| std::fs::read_to_string(&g.skill_path).ok())
                    .map(|s| lint_skill(&s, Some(&spec), &SkillBudget::default()).passed)
                    .unwrap_or(false);
                (conf.score, skill_ok)
            },
        ));
        let _ = std::fs::remove_dir_all(&tmp_base);
    }

    if want("e2e_workspace_gate") {
        let har = make_har_json(40);
        let tmp_base = std::env::temp_dir().join("cli_anything_perf_e2e");
        let har_path = tmp_base.join("input.har");
        let _ = std::fs::remove_dir_all(&tmp_base);
        let _ = std::fs::create_dir_all(&tmp_base);
        let _ = std::fs::write(&har_path, &har);
        results.push(measure(
            "e2e_workspace_gate",
            "har_entries",
            40,
            1,
            10,
            || {
                let ws = tmp_base.join("ws");
                let _ = std::fs::remove_dir_all(&ws);
                let s = synthesize_workspace(
                    &har_path,
                    "bench-e2e",
                    &ws,
                    PolicyMode::CleanRoom,
                )
                .ok();
                let g = generate_for_workspace(&ws).ok();
                let gate = run_workspace_gate(&ws).ok();
                (
                    s.map(|x| x.endpoints).unwrap_or(0),
                    g.map(|x| x.files_written.len()).unwrap_or(0),
                    gate.map(|x| x.passed).unwrap_or(false),
                )
            },
        ));
        let _ = std::fs::remove_dir_all(&tmp_base);
    }

    results
}

fn run_scaling_sweeps() -> Vec<Value> {
    let mut tables = Vec::new();

    // 1. wire_diff scaling: 1 -> 10^3 fields
    {
        let mut pts = Vec::new();
        for n in [1u64, 10, 100, 1_000] {
            let (exs, cfg) = make_diff_exchanges(n as usize, 10);
            let samples = if n >= 1_000 { 7 } else { 15 };
            let st = measure("wire_diff", "json_fields", n, 2, samples, || {
                diff_exchanges(&exs, &exs, &cfg)
            });
            pts.push((n, st));
        }
        tables.push(build_12_step_table(
            "wire_diff",
            "json_fields",
            "O(n)",
            &pts,
            None,
        ));
    }

    // 2. wire_redact_scan scaling: 100 -> 10^6 bytes
    {
        let mut pts = Vec::new();
        for n in [100u64, 1_000, 10_000, 100_000, 1_000_000] {
            let corpus = make_redact_corpus(n as usize);
            let samples = if n >= 1_000_000 { 5 } else { 15 };
            let st = measure("wire_redact_scan", "bytes", n, 2, samples, || {
                let r = redact_secrets(&corpus);
                let s = scrub_privacy_text(&r, Some("/home/antigravity"));
                scan_for_unredacted_secrets(&s).len()
            });
            pts.push((n, st));
        }
        tables.push(build_12_step_table(
            "wire_redact_scan",
            "bytes",
            "O(n)",
            &pts,
            None,
        ));
    }

    // 3. inspect_js_bundle scaling: 10^3 -> 10^6 bytes
    {
        let mut pts = Vec::new();
        let opts = WebFrontendOptions::default();
        for n in [1_000u64, 10_000, 100_000, 1_000_000] {
            let fetcher = make_js_bundle_fetcher(n as usize);
            let samples = if n >= 1_000_000 { 5 } else { 11 };
            let st = measure("inspect_js_bundle", "bytes", n, 1, samples, || {
                synthesize_from_web_url_with(
                    "bench-web",
                    "https://app.bench.example/",
                    &opts,
                    PolicyMode::CleanRoom,
                    &fetcher,
                )
                .map(|b| b.target.endpoints.len())
                .unwrap_or(0)
            });
            pts.push((n, st));
        }
        tables.push(build_12_step_table(
            "inspect_js_bundle",
            "bytes",
            "O(n)",
            &pts,
            Some((10_000_000, "capped by max_bundle_bytes (default 2-10 MB)")),
        ));
    }

    // 4. inspect_native_elf scaling: 10^3 -> 10^7 bytes
    {
        let mut pts = Vec::new();
        for n in [1_000u64, 10_000, 100_000, 1_000_000, 10_000_000] {
            let elf = make_native_elf_bytes(n as usize);
            let samples = if n >= 10_000_000 { 5 } else { 11 };
            let st = measure("inspect_native_elf", "bytes", n, 1, samples, || {
                inspect_native_binary_bytes("bench.elf", &elf, PolicyMode::AuthorizedDeep)
                    .map(|r| r.endpoints.len())
                    .unwrap_or(0)
            });
            pts.push((n, st));
        }
        tables.push(build_12_step_table(
            "inspect_native_elf",
            "bytes",
            "O(n)",
            &pts,
            Some((536_870_912, "capped by MAX_NATIVE_BINARY_SCAN_BYTES (512 MiB)")),
        ));
    }

    // 5. codegen_and_lint scaling: 1 -> 10^3 endpoints
    {
        let mut pts = Vec::new();
        let tmp_base = std::env::temp_dir().join("cli_anything_perf_codegen_scale");
        let _ = std::fs::remove_dir_all(&tmp_base);
        let _ = std::fs::create_dir_all(&tmp_base);
        for n in [1u64, 10, 100, 1_000] {
            let target = make_target_spec(n as usize);
            let samples = if n >= 1_000 { 5 } else { 11 };
            let st = measure("codegen_and_lint", "endpoints", n, 1, samples, || {
                let spec = compile_target_to_clispec(&target);
                let conf = validate_clispec(&spec);
                let gen_out = generate_workspace_artifacts(&target, &tmp_base).ok();
                let skill_ok = gen_out
                    .as_ref()
                    .and_then(|g| std::fs::read_to_string(&g.skill_path).ok())
                    .map(|s| lint_skill(&s, Some(&spec), &SkillBudget::default()).passed)
                    .unwrap_or(false);
                (conf.score, skill_ok)
            });
            pts.push((n, st));
        }
        let _ = std::fs::remove_dir_all(&tmp_base);
        tables.push(build_12_step_table(
            "codegen_and_lint",
            "endpoints",
            "O(n)",
            &pts,
            None,
        ));
    }

    tables
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let json_mode = args.iter().any(|a| a == "--json");
    let scale_mode = args.iter().any(|a| a == "--scale");
    let only = args
        .windows(2)
        .find(|w| w[0] == "--only")
        .map(|w| w[1].as_str());

    let core = run_core_benchmarks(only);
    let scaling = if scale_mode {
        run_scaling_sweeps()
    } else {
        Vec::new()
    };

    if json_mode {
        let report = json!({
            "peak_rss_kib": read_peak_rss_kib(),
            "core": core.iter().map(BenchStats::to_json).collect::<Vec<_>>(),
            "scaling": scaling,
        });
        if let Ok(s) = serde_json::to_string_pretty(&report) {
            println!("{s}");
        }
    } else {
        println!(
            "{:<22} {:>10} {:>10} {:>10} {:>12} {:>10}",
            "benchmark", "p50_ms", "p95_ms", "stddev_ms", "units/sec", "rss_kib"
        );
        for st in &core {
            println!(
                "{:<22} {:>10.3} {:>10.3} {:>10.3} {:>12.1} {:>10}",
                st.name,
                st.p50_ns as f64 / 1e6,
                st.p95_ns as f64 / 1e6,
                st.stddev_ns / 1e6,
                st.units_per_sec,
                st.peak_rss_kib,
            );
        }
    }

    ExitCode::SUCCESS
}
