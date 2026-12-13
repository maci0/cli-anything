use crate::diff::{NormalizerConfig, WireDiffFinding, diff_exchanges};
use crate::proxy::{decode_wire_body, decompress_body, detect_content_encoding};
use crate::redact::Redactor;
use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::{OrderedHeader, TransportProtocol, WireExchange, WireResponse};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Single divergence observed between primary and candidate servers during read-only shadow replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowMismatch {
    pub exchange_id: String,
    pub method: String,
    pub target: String,
    pub findings: Vec<WireDiffFinding>,
}

/// Summary report produced by [`run_shadow_compare`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowReport {
    pub total_compared: usize,
    pub matched: usize,
    pub mismatches: Vec<ShadowMismatch>,
}

/// Replays strictly read-only (`GET`, `HEAD`, `OPTIONS`) exchanges against both
/// `primary_base_url` and `candidate_base_url`, scrubs both responses with [`Redactor`],
/// and diffs them using `cfg`.
///
/// Refuses the entire batch with [`ErrorKind::PolicyDenied`] BEFORE sending any request if
/// any exchange uses a non-read-only HTTP method.
pub fn run_shadow_compare(
    primary_base_url: &str,
    candidate_base_url: &str,
    exchanges: &[WireExchange],
    cfg: &NormalizerConfig,
) -> Result<ShadowReport, ToolError> {
    // Enforce strict read-only policy up front before any network I/O.
    for ex in exchanges {
        let method = ex.request.method.to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
            return Err(ToolError::new(
                ErrorKind::PolicyDenied,
                format!(
                    "shadow compare refused non-read-only method '{}' on exchange '{}' ({})",
                    ex.request.method, ex.id, ex.request.url
                ),
            )
            .with_hint("Only GET, HEAD, and OPTIONS requests are permitted in shadow compare"));
        }
    }

    let primary_ep = parse_base_url(primary_base_url)?;
    let candidate_ep = parse_base_url(candidate_base_url)?;

    let mut matched = 0usize;
    let mut mismatches = Vec::new();

    for ex in exchanges {
        let target = extract_target(&ex.request.url);
        let primary_resp = send_http1_readonly(
            &primary_ep,
            &ex.request.method,
            &target,
            &ex.request.headers,
        )?;
        let candidate_resp = send_http1_readonly(
            &candidate_ep,
            &ex.request.method,
            &target,
            &ex.request.headers,
        )?;

        let mut primary_ex = WireExchange {
            id: ex.id.clone(),
            evidence_id: None,
            captured_at: None,
            request: ex.request.clone(),
            response: primary_resp,
            redactions: Vec::new(),
            volatile_pointers: Vec::new(),
        };
        let mut candidate_ex = WireExchange {
            id: ex.id.clone(),
            evidence_id: None,
            captured_at: None,
            request: ex.request.clone(),
            response: candidate_resp,
            redactions: Vec::new(),
            volatile_pointers: Vec::new(),
        };

        let mut redactor_primary = Redactor::new();
        redactor_primary.scrub_exchange(&mut primary_ex);
        let mut redactor_candidate = Redactor::new();
        redactor_candidate.scrub_exchange(&mut candidate_ex);

        let diff = diff_exchanges(&[primary_ex], &[candidate_ex], cfg);
        if diff.matched {
            matched += 1;
        } else {
            mismatches.push(ShadowMismatch {
                exchange_id: ex.id.clone(),
                method: ex.request.method.clone(),
                target,
                findings: diff.findings,
            });
        }
    }

    Ok(ShadowReport {
        total_compared: exchanges.len(),
        matched,
        mismatches,
    })
}

struct BaseEndpoint {
    connect_addr: String,
    host_header: String,
}

fn parse_base_url(raw: &str) -> Result<BaseEndpoint, ToolError> {
    let normalized = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };
    let parsed = url::Url::parse(&normalized).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid shadow base URL '{raw}': {e}"),
        )
    })?;
    let host = parsed.host_str().ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, format!("shadow base URL missing host: '{raw}'"))
    })?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let host_header = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    Ok(BaseEndpoint {
        connect_addr: format!("{host}:{port}"),
        host_header,
    })
}

fn extract_target(raw_url: &str) -> String {
    if let Ok(u) = url::Url::parse(raw_url) {
        match u.query() {
            Some(q) => format!("{}?{q}", u.path()),
            None => u.path().to_string(),
        }
    } else if raw_url.starts_with('/') {
        raw_url.to_string()
    } else {
        format!("/{raw_url}")
    }
}

fn send_http1_readonly(
    ep: &BaseEndpoint,
    method: &str,
    target: &str,
    headers: &[OrderedHeader],
) -> Result<WireResponse, ToolError> {
    let mut stream = TcpStream::connect(&ep.connect_addr).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("shadow compare failed to connect to {}: {e}", ep.connect_addr),
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut req = format!("{} {target} HTTP/1.1\r\n", method.to_ascii_uppercase());
    let mut has_host = false;
    for h in headers {
        if h.name.eq_ignore_ascii_case("host") {
            has_host = true;
            req.push_str(&format!("Host: {}\r\n", ep.host_header));
        } else if h.name.eq_ignore_ascii_case("connection")
            || h.name.eq_ignore_ascii_case("content-length")
            || h.name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        } else {
            req.push_str(&format!("{}: {}\r\n", h.name, h.value));
        }
    }
    if !has_host {
        req.push_str(&format!("Host: {}\r\n", ep.host_header));
    }
    req.push_str("Connection: close\r\n\r\n");

    stream.write_all(req.as_bytes()).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("shadow compare failed writing request: {e}"),
        )
    })?;
    stream.flush().map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("shadow compare failed flushing request: {e}"),
        )
    })?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("shadow compare failed reading status line: {e}"),
        )
    })?;
    if n == 0 {
        return Err(ToolError::new(
            ErrorKind::Network,
            "shadow compare received empty response from server",
        ));
    }
    let mut parts = status_line.trim_end_matches(['\r', '\n']).splitn(3, ' ');
    let _ver = parts.next();
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            ToolError::new(
                ErrorKind::Network,
                format!("invalid HTTP status line: {status_line}"),
            )
        })?;

    let mut resp_headers = Vec::new();
    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let trimmed_val = val.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_len = trimmed_val.parse::<usize>().ok();
            }
            resp_headers.push(OrderedHeader::new(name.to_string(), trimmed_val));
        }
    }

    let raw_body = if method.eq_ignore_ascii_case("HEAD") {
        Vec::new()
    } else if let Some(len) = content_len {
        let mut buf = vec![0u8; len];
        let _ = reader.read_exact(&mut buf);
        buf
    } else {
        let mut buf = Vec::new();
        let _ = reader.read_to_end(&mut buf);
        buf
    };

    let encoding = detect_content_encoding(&resp_headers);
    let decoded = decompress_body(&raw_body, encoding);
    let ct = resp_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.as_str());
    let body = decode_wire_body(&decoded, ct);

    Ok(WireResponse {
        status,
        protocol: TransportProtocol::Http11,
        headers: resp_headers,
        content_encoding: encoding,
        body,
        stream_frames: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::ReplayServer;
    use cli_anything_ir::{ContentEncoding, WireBody, WireRequest};

    fn sample_exchange(id: &str, method: &str, url: &str, status: u16, body: serde_json::Value) -> WireExchange {
        WireExchange {
            id: id.to_string(),
            evidence_id: None,
            captured_at: None,
            request: WireRequest {
                method: method.to_string(),
                url: url.to_string(),
                protocol: TransportProtocol::Http11,
                headers: vec![OrderedHeader::new("Accept", "application/json")],
                content_encoding: ContentEncoding::Identity,
                body: WireBody::Empty,
            },
            response: WireResponse {
                status,
                protocol: TransportProtocol::Http11,
                headers: vec![OrderedHeader::new("Content-Type", "application/json")],
                content_encoding: ContentEncoding::Identity,
                body: WireBody::Json {
                    raw: Some(body.to_string()),
                    value: body,
                },
                stream_frames: Vec::new(),
            },
            redactions: Vec::new(),
            volatile_pointers: Vec::new(),
        }
    }

    #[test]
    fn shadow_compare_refuses_mutating_methods_with_policy_denied() {
        let post_ex = sample_exchange(
            "ex_post",
            "POST",
            "http://example.com/v1/todos",
            201,
            serde_json::json!({"id": 1}),
        );
        let err = run_shadow_compare(
            "http://127.0.0.1:1",
            "http://127.0.0.1:2",
            &[post_ex],
            &NormalizerConfig::default(),
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::PolicyDenied);
    }

    #[test]
    fn shadow_compare_detects_matches_and_mismatches() {
        let ex1 = sample_exchange(
            "ex_1",
            "GET",
            "http://example.com/v1/items",
            200,
            serde_json::json!({"items": [1, 2]}),
        );
        let ex2_primary = sample_exchange(
            "ex_2",
            "GET",
            "http://example.com/v1/version",
            200,
            serde_json::json!({"version": "1.0"}),
        );
        let ex2_candidate = sample_exchange(
            "ex_2",
            "GET",
            "http://example.com/v1/version",
            200,
            serde_json::json!({"version": "2.0"}),
        );

        let primary = ReplayServer::new(vec![ex1.clone(), ex2_primary.clone()])
            .start()
            .unwrap();
        let candidate = ReplayServer::new(vec![ex1.clone(), ex2_candidate])
            .start()
            .unwrap();

        let report = run_shadow_compare(
            &primary.base_url(),
            &candidate.base_url(),
            &[ex1, ex2_primary],
            &NormalizerConfig::default(),
        )
        .unwrap();

        assert_eq!(report.total_compared, 2);
        assert_eq!(report.matched, 1);
        assert_eq!(report.mismatches.len(), 1);
        assert_eq!(report.mismatches[0].exchange_id, "ex_2");
        assert!(!report.mismatches[0].findings.is_empty());

        primary.shutdown();
        candidate.shutdown();
    }
}
