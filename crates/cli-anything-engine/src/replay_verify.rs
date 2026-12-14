use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::{
    ContentEncoding, OrderedHeader, TransportProtocol, WireBody, WireExchange, WireRequest,
    WireResponse,
};
use cli_anything_wire::{
    CassetteLockfile, ChaosFault, NormalizerConfig, ReplayServer, WireDiffCategory,
    WireDiffFinding, WireDiffReport, diff_exchanges, load_cassette_jsonl,
};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Report produced by [`replay_workspace_cassettes`] after round-tripping recorded
/// wire exchanges over loopback TCP against [`ReplayServer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayVerificationReport {
    pub passed: bool,
    pub workspace_dir: PathBuf,
    pub cassette_file: String,
    pub exchanges_replayed: usize,
    pub status_matches: usize,
    pub diff: WireDiffReport,
}

/// Loads and verifies the primary locked cassette from `<ws_dir>/cassettes/cases.json`.
pub(crate) fn load_workspace_cassette(
    ws_dir: &Path,
) -> Result<(String, Vec<WireExchange>), ToolError> {
    let cassettes_dir = ws_dir.join("cassettes");
    let cases_path = cassettes_dir.join("cases.json");
    let cases_raw = crate::safefile::read_regular_string_bounded(&cases_path, 8 * 1024 * 1024)
        .map_err(|e| {
            let kind = if e.kind() == std::io::ErrorKind::NotFound {
                ErrorKind::NotFound
            } else {
                ErrorKind::PolicyDenied
            };
            ToolError::new(
                kind,
                format!("cannot safely read cassette lockfile '{}': {e}", cases_path.display()),
            )
            .with_hint("Run 'cli-anything synthesize' first to capture and lock workspace cassettes")
        })?;

    let lockfile: CassetteLockfile = serde_json::from_str(&cases_raw).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid cassette lockfile '{}': {e}", cases_path.display()),
        )
    })?;
    lockfile.verify_dir(&cassettes_dir)?;

    let cassette_file = lockfile
        .cases
        .get("captured")
        .or_else(|| lockfile.cases.values().next())
        .map(|m| m.file.clone())
        .unwrap_or_else(|| "captured.cassette.jsonl".to_string());

    let cassette_path = cassettes_dir.join(&cassette_file);
    let exchanges = load_cassette_jsonl(&cassette_path)?;
    Ok((cassette_file, exchanges))
}

/// Replays `exchanges` over loopback TCP against an ephemeral [`ReplayServer`], returning
/// `(expected_http1, actual_exchanges)`.
pub(crate) fn replay_exchanges_locally(
    exchanges: &[WireExchange],
) -> Result<(Vec<WireExchange>, Vec<WireExchange>), ToolError> {
    if exchanges.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let handle = ReplayServer::new(exchanges.to_vec()).start()?;
    let base_url = handle.base_url();
    let host_port = base_url
        .strip_prefix("http://")
        .unwrap_or(&base_url)
        .to_string();

    let mut responses = Vec::with_capacity(exchanges.len());
    for ex in exchanges {
        let resp = send_http1_request(&host_port, &ex.request)?;
        responses.push(resp);
    }

    let recorded_requests = handle.shutdown();

    let mut actual_exchanges = Vec::with_capacity(recorded_requests.len().min(responses.len()));
    for (idx, (mut req, resp)) in recorded_requests
        .into_iter()
        .zip(responses)
        .enumerate()
    {
        // Reconstruct form-urlencoded body if the wire request carried application/x-www-form-urlencoded.
        if let WireBody::Text { ref text, .. } = req.body
            && req
                .header_ci("content-type")
                .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/x-www-form-urlencoded"))
            && let Some(expected) = exchanges.get(idx)
            && matches!(expected.request.body, WireBody::FormUrlEncoded { .. })
        {
            let fields = decode_form_pairs(text);
            req.body = WireBody::FormUrlEncoded {
                fields,
                raw: Some(text.clone()),
            };
        }

        let id = exchanges
            .get(idx)
            .map(|e| e.id.clone())
            .unwrap_or_else(|| format!("replay_{idx:04}"));
        actual_exchanges.push(WireExchange {
            id,
            evidence_id: None,
            captured_at: None,
            request: req,
            response: resp,
            redactions: Vec::new(),
            volatile_pointers: Vec::new(),
        });
    }

    // Adapt expected protocol metadata to HTTP/1.1 since ReplayServer speaks local HTTP/1.1 loopback,
    // while keeping method, raw target/query, ordered headers, body, and status strictly intact.
    let expected_http1: Vec<WireExchange> = exchanges
        .iter()
        .cloned()
        .map(|mut ex| {
            ex.request.protocol = TransportProtocol::Http11;
            ex.request.content_encoding = ContentEncoding::Identity;
            ex.response.protocol = TransportProtocol::Http11;
            ex.response.content_encoding = ContentEncoding::Identity;
            ex
        })
        .collect();

    Ok((expected_http1, actual_exchanges))
}

/// Starts a local [`ReplayServer`] with the workspace's locked cassette, replays every
/// recorded request verbatim over TCP to prove wire-level round-trip fidelity, and diffs
/// expected vs actual exchanges.
pub fn replay_workspace_cassettes(ws_dir: &Path) -> Result<ReplayVerificationReport, ToolError> {
    let (cassette_file, exchanges) = load_workspace_cassette(ws_dir)?;
    if exchanges.is_empty() {
        return Ok(ReplayVerificationReport {
            passed: true,
            workspace_dir: ws_dir.to_path_buf(),
            cassette_file,
            exchanges_replayed: 0,
            status_matches: 0,
            diff: WireDiffReport {
                matched: true,
                exchanges_compared: 0,
                findings: Vec::new(),
            },
        });
    }

    let (expected_http1, actual_exchanges) = replay_exchanges_locally(&exchanges)?;

    let diff = diff_exchanges(
        &expected_http1,
        &actual_exchanges,
        &NormalizerConfig::default(),
    );

    let status_matches = expected_http1
        .iter()
        .zip(actual_exchanges.iter())
        .filter(|(exp, act)| exp.response.status == act.response.status)
        .count();

    let exchanges_replayed = actual_exchanges.len();
    let passed = diff.matched
        && exchanges_replayed == exchanges.len()
        && status_matches == exchanges.len();

    Ok(ReplayVerificationReport {
        passed,
        workspace_dir: ws_dir.to_path_buf(),
        cassette_file,
        exchanges_replayed,
        status_matches,
        diff,
    })
}

/// Exercises the workspace's locked cassette against [`ReplayServer`] under a deterministic
/// chaos matrix (`ChaosFault::rate_limit`, `ChaosFault::mid_flow_auth_expiry`, and
/// `ChaosFault::truncated_body`), verifying every fault fires deterministically and that
/// subsequent normal replay achieves 100% wire parity.
pub fn replay_workspace_chaos(ws_dir: &Path) -> Result<ReplayVerificationReport, ToolError> {
    let (cassette_file, exchanges) = load_workspace_cassette(ws_dir)?;
    let Some(first_ex) = exchanges.first() else {
        return Ok(ReplayVerificationReport {
            passed: true,
            workspace_dir: ws_dir.to_path_buf(),
            cassette_file,
            exchanges_replayed: 0,
            status_matches: 0,
            diff: WireDiffReport {
                matched: true,
                exchanges_compared: 0,
                findings: Vec::new(),
            },
        });
    };

    let mut chaos_findings = Vec::new();

    // 1. Rate-limit chaos: 429 Too Many Requests with explicit Retry-After header.
    {
        let handle = ReplayServer::new(exchanges.clone())
            .with_chaos(vec![ChaosFault::rate_limit(
                0,
                5,
                r#"{"error":"rate_limited"}"#,
            )])
            .start()?;
        let base_url = handle.base_url();
        let host_port = base_url.strip_prefix("http://").unwrap_or(&base_url);
        let resp = send_http1_request(host_port, &first_ex.request)?;
        handle.shutdown();

        if resp.status != 429 || resp.header_ci("retry-after") != Some("5") {
            chaos_findings.push(WireDiffFinding {
                exchange_index: 0,
                category: WireDiffCategory::StatusMismatch,
                location: "chaos.rate_limit".to_string(),
                expected: "429 Retry-After: 5".to_string(),
                actual: format!(
                    "{} Retry-After: {}",
                    resp.status,
                    resp.header_ci("retry-after").unwrap_or("<missing>")
                ),
            });
        }
    }

    // 2. Mid-flow auth expiry chaos: 401 on first attempt, recorded status on retry.
    {
        let handle = ReplayServer::new(exchanges.clone())
            .with_chaos(vec![ChaosFault::mid_flow_auth_expiry(0)])
            .start()?;
        let base_url = handle.base_url();
        let host_port = base_url.strip_prefix("http://").unwrap_or(&base_url);
        let first_resp = send_http1_request(host_port, &first_ex.request)?;
        let retry_resp = send_http1_request(host_port, &first_ex.request)?;
        handle.shutdown();

        if first_resp.status != 401 || first_resp.header_ci("www-authenticate").is_none() {
            chaos_findings.push(WireDiffFinding {
                exchange_index: 0,
                category: WireDiffCategory::StatusMismatch,
                location: "chaos.mid_flow_auth_expiry.first".to_string(),
                expected: "401 with WWW-Authenticate".to_string(),
                actual: format!("status={}", first_resp.status),
            });
        }
        if retry_resp.status != first_ex.response.status {
            chaos_findings.push(WireDiffFinding {
                exchange_index: 0,
                category: WireDiffCategory::StatusMismatch,
                location: "chaos.mid_flow_auth_expiry.retry".to_string(),
                expected: first_ex.response.status.to_string(),
                actual: retry_resp.status.to_string(),
            });
        }
    }

    // 3. Truncated body chaos: declares full Content-Length but closes early -> Network EOF error.
    {
        let full_payload = r#"{"status":"truncated_chaos_probe_payload"}"#;
        let handle = ReplayServer::new(exchanges.clone())
            .with_chaos(vec![ChaosFault::truncated_body(0, 10, full_payload)])
            .start()?;
        let base_url = handle.base_url();
        let host_port = base_url.strip_prefix("http://").unwrap_or(&base_url);
        let truncated_res = send_http1_request(host_port, &first_ex.request);
        handle.shutdown();

        match truncated_res {
            Err(err) if err.kind == ErrorKind::Network => {}
            Err(other) => {
                chaos_findings.push(WireDiffFinding {
                    exchange_index: 0,
                    category: WireDiffCategory::BodyMismatch,
                    location: "chaos.truncated_body".to_string(),
                    expected: "Network EOF error".to_string(),
                    actual: format!("{:?}: {}", other.kind, other.message),
                });
            }
            Ok(resp) => {
                chaos_findings.push(WireDiffFinding {
                    exchange_index: 0,
                    category: WireDiffCategory::BodyMismatch,
                    location: "chaos.truncated_body".to_string(),
                    expected: "Network EOF error on truncated stream".to_string(),
                    actual: format!("unexpected complete response status={}", resp.status),
                });
            }
        }
    }

    // 4. Subsequent normal replay must match 100%.
    let mut report = replay_workspace_cassettes(ws_dir)?;
    if !chaos_findings.is_empty() {
        report.diff.findings.extend(chaos_findings);
        report.diff.matched = false;
        report.passed = false;
    }

    Ok(report)
}

fn send_http1_request(host_port: &str, req: &WireRequest) -> Result<WireResponse, ToolError> {
    let mut stream = TcpStream::connect(host_port).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to connect to local replay server at '{host_port}': {e}"),
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let target = extract_request_target(&req.url);
    let body_bytes = serialize_wire_body(&req.body)?;

    let mut raw_head = format!("{} {} HTTP/1.1\r\n", req.method, target);
    let has_host = req
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("host"));
    if !has_host {
        raw_head.push_str(&format!("Host: {host_port}\r\n"));
    }

    for h in &req.headers {
        if h.name.eq_ignore_ascii_case("content-length")
            || h.name.eq_ignore_ascii_case("connection")
            || h.name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        raw_head.push_str(&format!("{}: {}\r\n", h.name, h.value));
    }
    if !body_bytes.is_empty() {
        raw_head.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    raw_head.push_str("Connection: close\r\n\r\n");

    stream.write_all(raw_head.as_bytes()).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to write replay request headers: {e}"),
        )
    })?;
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).map_err(|e| {
            ToolError::new(
                ErrorKind::Network,
                format!("failed to write replay request body: {e}"),
            )
        })?;
    }
    stream.flush().map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to flush replay request: {e}"),
        )
    })?;

    read_http1_response(stream)
}

fn read_http1_response(stream: TcpStream) -> Result<WireResponse, ToolError> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to read replay status line: {e}"),
        )
    })?;
    if n == 0 {
        return Err(ToolError::new(
            ErrorKind::Network,
            "replay server closed connection before sending HTTP status line",
        ));
    }

    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            ToolError::new(
                ErrorKind::Network,
                format!("malformed HTTP status line from replay server: '{}'", status_line.trim()),
            )
        })?;

    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut media_type: Option<String> = None;

    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).map_err(|e| {
            ToolError::new(
                ErrorKind::Network,
                format!("failed to read replay response header: {e}"),
            )
        })?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let val_trimmed = val.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_len = val_trimmed.parse().ok();
            } else if name.eq_ignore_ascii_case("content-type") {
                media_type = Some(val_trimmed.clone());
            }
            headers.push(OrderedHeader::new(name.to_string(), val_trimmed));
        }
    }

    let mut body_buf = Vec::new();
    if let Some(len) = content_len {
        body_buf.resize(len, 0);
        if len > 0 {
            reader.read_exact(&mut body_buf).map_err(|e| {
                ToolError::new(
                    ErrorKind::Network,
                    format!("failed to read {len} response body bytes from replay server: {e}"),
                )
            })?;
        }
    } else {
        reader.read_to_end(&mut body_buf).map_err(|e| {
            ToolError::new(
                ErrorKind::Network,
                format!("failed to read response body from replay server: {e}"),
            )
        })?;
    }

    let body = if body_buf.is_empty() {
        WireBody::Empty
    } else {
        let text = String::from_utf8_lossy(&body_buf).into_owned();
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            WireBody::Json {
                value,
                raw: Some(text),
            }
        } else {
            WireBody::Text { media_type, text }
        }
    };

    Ok(WireResponse {
        status,
        protocol: TransportProtocol::Http11,
        headers,
        content_encoding: ContentEncoding::Identity,
        body,
        stream_frames: Vec::new(),
    })
}

fn extract_request_target(raw_url: &str) -> String {
    if raw_url.starts_with('/') {
        return raw_url.to_string();
    }
    if let Some((_, after_scheme)) = raw_url.split_once("://") {
        if let Some(slash_idx) = after_scheme.find('/') {
            return after_scheme[slash_idx..].to_string();
        }
        return "/".to_string();
    }
    format!("/{raw_url}")
}

fn serialize_wire_body(body: &WireBody) -> Result<Vec<u8>, ToolError> {
    match body {
        WireBody::Empty => Ok(Vec::new()),
        WireBody::Json { value, raw } => {
            if let Some(raw_text) = raw {
                Ok(raw_text.as_bytes().to_vec())
            } else {
                serde_json::to_vec(value).map_err(|e| {
                    ToolError::new(
                        ErrorKind::Internal,
                        format!("failed to serialize JSON request body: {e}"),
                    )
                })
            }
        }
        WireBody::FormUrlEncoded { fields, raw } => {
            if let Some(raw_text) = raw {
                Ok(raw_text.as_bytes().to_vec())
            } else {
                let encoded = fields
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("&");
                Ok(encoded.into_bytes())
            }
        }
        WireBody::Text { text, .. } => Ok(text.as_bytes().to_vec()),
        WireBody::Multipart { .. } | WireBody::Protobuf { .. } | WireBody::Binary { .. } => {
            Ok(Vec::new())
        }
    }
}

fn decode_form_pairs(raw: &str) -> Vec<(String, String)> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split('&')
        .filter(|part| !part.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (pair.to_string(), String::new()),
        })
        .collect()
}
