use crate::redact::Redactor;
use cli_anything_evidence::{ErrorKind, EvidenceId, ToolError};
use cli_anything_ir::{
    ContentEncoding, OrderedHeader, StreamFrame, TransportProtocol, WireBody, WireExchange,
    WireRequest, WireResponse,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Deserialize)]
struct CdpEvent {
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Default)]
struct PendingExchange {
    request_id: String,
    first_timestamp: Option<f64>,
    captured_at: Option<String>,
    method: Option<String>,
    url: Option<String>,
    req_protocol: TransportProtocol,
    req_headers: Vec<OrderedHeader>,
    req_body: WireBody,
    status: u16,
    res_protocol: TransportProtocol,
    res_headers: Vec<OrderedHeader>,
    res_body: WireBody,
    stream_frames: Vec<StreamFrame>,
    is_websocket: bool,
}

/// Parses a Chrome DevTools Protocol (CDP) NDJSON event stream into correlated,
/// pre-redacted [`WireExchange`] entries.
///
/// Correlates `Network.requestWillBeSent`, `Network.responseReceived`,
/// `Network.webSocketCreated`, `Network.webSocketFrameSent`, and
/// `Network.webSocketFrameReceived` by `params.requestId`, attaches WebSocket frames
/// to `response.stream_frames`, and runs [`Redactor`] over every exchange before returning.
pub fn parse_cdp_events(source_name: &str, ndjson: &str) -> Result<Vec<WireExchange>, ToolError> {
    let mut order: Vec<String> = Vec::new();
    let mut pending: HashMap<String, PendingExchange> = HashMap::new();

    for (line_idx, raw_line) in ndjson.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let event: CdpEvent = serde_json::from_str(line).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!("invalid CDP NDJSON at line {}: {e}", line_idx + 1),
            )
            .with_hint("Provide one Chrome DevTools Protocol JSON event object per line")
        })?;

        let Some(request_id) = event
            .params
            .get("requestId")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        else {
            continue;
        };

        let timestamp = event.params.get("timestamp").and_then(Value::as_f64);

        match event.method.as_str() {
            "Network.requestWillBeSent" => {
                let entry = get_or_insert_pending(&mut order, &mut pending, &request_id);
                if entry.first_timestamp.is_none() {
                    entry.first_timestamp = timestamp;
                }
                if entry.captured_at.is_none()
                    && let Some(wall) = event.params.get("wallTime").and_then(Value::as_f64)
                {
                    entry.captured_at = Some(format!("{wall:.3}"));
                }
                if let Some(req) = event.params.get("request") {
                    if let Some(m) = req.get("method").and_then(Value::as_str) {
                        entry.method = Some(m.to_ascii_uppercase());
                    }
                    if let Some(u) = req.get("url").and_then(Value::as_str) {
                        entry.url = Some(u.to_string());
                    }
                    if let Some(hdrs) = req.get("headers").and_then(Value::as_object) {
                        entry.req_headers = parse_header_map(hdrs);
                    }
                    if let Some(post_data) = req.get("postData").and_then(Value::as_str) {
                        entry.req_body = parse_wire_body(post_data, header_value(&entry.req_headers, "content-type"));
                    }
                }
            }
            "Network.responseReceived" => {
                let entry = get_or_insert_pending(&mut order, &mut pending, &request_id);
                if entry.first_timestamp.is_none() {
                    entry.first_timestamp = timestamp;
                }
                if let Some(resp) = event.params.get("response") {
                    if entry.url.is_none()
                        && let Some(u) = resp.get("url").and_then(Value::as_str)
                    {
                        entry.url = Some(u.to_string());
                    }
                    if let Some(status) = resp.get("status").and_then(Value::as_u64) {
                        entry.status = u16::try_from(status).unwrap_or(200);
                    }
                    let proto = parse_cdp_protocol(resp.get("protocol").and_then(Value::as_str));
                    entry.res_protocol = proto.clone();
                    if entry.req_protocol == TransportProtocol::Http11 && proto != TransportProtocol::Http11 {
                        entry.req_protocol = proto;
                    }
                    if let Some(hdrs) = resp.get("headers").and_then(Value::as_object) {
                        entry.res_headers = parse_header_map(hdrs);
                    }
                    let mime = resp
                        .get("mimeType")
                        .and_then(Value::as_str)
                        .or_else(|| header_value(&entry.res_headers, "content-type"));
                    if let Some(body) = resp.get("body").and_then(Value::as_str) {
                        entry.res_body = parse_wire_body(body, mime);
                    }
                }
            }
            "Network.webSocketCreated" => {
                let entry = get_or_insert_pending(&mut order, &mut pending, &request_id);
                entry.is_websocket = true;
                if entry.first_timestamp.is_none() {
                    entry.first_timestamp = timestamp;
                }
                if entry.method.is_none() {
                    entry.method = Some("GET".to_string());
                }
                if let Some(u) = event.params.get("url").and_then(Value::as_str) {
                    entry.url = Some(u.to_string());
                }
                if entry.status == 0 {
                    entry.status = 101;
                }
                entry.req_protocol = TransportProtocol::WebSocket;
                entry.res_protocol = TransportProtocol::WebSocket;
            }
            "Network.webSocketFrameSent" => {
                let entry = get_or_insert_pending(&mut order, &mut pending, &request_id);
                entry.is_websocket = true;
                if entry.first_timestamp.is_none() {
                    entry.first_timestamp = timestamp;
                }
                if let Some(frame) = build_ws_frame(
                    "client_to_server",
                    event.params.get("response"),
                    entry.first_timestamp,
                    timestamp,
                ) {
                    entry.stream_frames.push(frame);
                }
            }
            "Network.webSocketFrameReceived" => {
                let entry = get_or_insert_pending(&mut order, &mut pending, &request_id);
                entry.is_websocket = true;
                if entry.first_timestamp.is_none() {
                    entry.first_timestamp = timestamp;
                }
                if let Some(frame) = build_ws_frame(
                    "server_to_client",
                    event.params.get("response"),
                    entry.first_timestamp,
                    timestamp,
                ) {
                    entry.stream_frames.push(frame);
                }
            }
            _ => {}
        }
    }

    let mut redactor = Redactor::new();
    let mut exchanges = Vec::with_capacity(order.len());

    for req_id in order {
        let Some(p) = pending.remove(&req_id) else {
            continue;
        };

        let method = p.method.unwrap_or_else(|| "GET".to_string());
        let url = p.url.unwrap_or_default();
        let status = if p.status == 0 && p.is_websocket {
            101
        } else {
            p.status
        };
        let req_protocol = if p.is_websocket {
            TransportProtocol::WebSocket
        } else {
            p.req_protocol
        };
        let res_protocol = if p.is_websocket {
            TransportProtocol::WebSocket
        } else {
            p.res_protocol
        };

        let req_encoding = detect_encoding(&p.req_headers);
        let res_encoding = detect_encoding(&p.res_headers);
        let locator = format!("{source_name}#request[{}]", p.request_id);
        let evidence_id = EvidenceId::from_material(
            "cdp_capture",
            &locator,
            format!("{method} {url}").as_bytes(),
        );

        let mut exchange = WireExchange {
            id: format!("ex_{:04}", exchanges.len() + 1),
            evidence_id: Some(evidence_id),
            captured_at: p.captured_at,
            request: WireRequest {
                method,
                url,
                protocol: req_protocol,
                headers: p.req_headers,
                content_encoding: req_encoding,
                body: p.req_body,
            },
            response: WireResponse {
                status,
                protocol: res_protocol,
                headers: p.res_headers,
                content_encoding: res_encoding,
                body: p.res_body,
                stream_frames: p.stream_frames,
            },
            redactions: Vec::new(),
            volatile_pointers: Vec::new(),
        };

        redactor.scrub_exchange(&mut exchange);
        exchanges.push(exchange);
    }

    Ok(exchanges)
}

fn get_or_insert_pending<'a>(
    order: &mut Vec<String>,
    pending: &'a mut HashMap<String, PendingExchange>,
    request_id: &str,
) -> &'a mut PendingExchange {
    if !pending.contains_key(request_id) {
        order.push(request_id.to_string());
        pending.insert(
            request_id.to_string(),
            PendingExchange {
                request_id: request_id.to_string(),
                req_protocol: TransportProtocol::Http11,
                res_protocol: TransportProtocol::Http11,
                req_body: WireBody::Empty,
                res_body: WireBody::Empty,
                ..Default::default()
            },
        );
    }
    pending.entry(request_id.to_string()).or_default()
}

fn parse_header_map(map: &serde_json::Map<String, Value>) -> Vec<OrderedHeader> {
    let mut out = Vec::with_capacity(map.len());
    for (name, val) in map {
        if name.starts_with(':') {
            continue;
        }
        let value = match val {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        out.push(OrderedHeader::new(name.clone(), value));
    }
    out
}

fn header_value<'a>(headers: &'a [OrderedHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn parse_wire_body(text: &str, media_type: Option<&str>) -> WireBody {
    if text.is_empty() {
        return WireBody::Empty;
    }
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        return WireBody::Json {
            value,
            raw: Some(text.to_string()),
        };
    }
    WireBody::Text {
        media_type: media_type.map(ToOwned::to_owned),
        text: text.to_string(),
    }
}

fn parse_cdp_protocol(raw: Option<&str>) -> TransportProtocol {
    let lower = raw.unwrap_or("http/1.1").to_ascii_lowercase();
    if lower.contains("h3") || lower.contains("http/3") {
        TransportProtocol::Http3
    } else if lower.contains("h2") || lower.contains("http/2") {
        TransportProtocol::Http2
    } else {
        TransportProtocol::Http11
    }
}

fn detect_encoding(headers: &[OrderedHeader]) -> ContentEncoding {
    let val = header_value(headers, "content-encoding").map(str::to_ascii_lowercase);
    match val.as_deref() {
        Some(v) if v.contains("zstd") => ContentEncoding::Zstd,
        Some(v) if v.contains("br") => ContentEncoding::Brotli,
        Some(v) if v.contains("gzip") => ContentEncoding::Gzip,
        Some(v) if v.contains("deflate") => ContentEncoding::Deflate,
        _ => ContentEncoding::Identity,
    }
}

fn build_ws_frame(
    direction: &str,
    response_obj: Option<&Value>,
    base_ts: Option<f64>,
    ts: Option<f64>,
) -> Option<StreamFrame> {
    let obj = response_obj?;
    let payload = obj
        .get("payloadData")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let opcode = obj.get("opcode").and_then(Value::as_u64).unwrap_or(1);
    let frame_type = match opcode {
        1 => "text",
        2 => "binary",
        8 => "close",
        9 => "ping",
        10 => "pong",
        _ => "continuation",
    };
    let offset_ms = match (base_ts, ts) {
        (Some(start), Some(cur)) if cur >= start => ((cur - start) * 1000.0).round() as u64,
        _ => 0,
    };
    Some(StreamFrame {
        direction: direction.to_string(),
        frame_type: frame_type.to_string(),
        payload,
        offset_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::scan_for_unredacted_secrets;

    #[test]
    fn parses_cdp_http_and_websocket_and_scrubs_secrets() {
        let ndjson = concat!(
            r#"{"method":"Network.requestWillBeSent","params":{"requestId":"req-1","timestamp":10.0,"wallTime":1700000000.5,"request":{"url":"https://api.example.com/v1/login?api_key=sk_live_secret123","method":"POST","headers":{"Authorization":"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart12345","Content-Type":"application/json"},"postData":"{\"user\":\"alice\",\"password\":\"hunter2\"}"}}}"#,
            "\n",
            r#"{"method":"Network.responseReceived","params":{"requestId":"req-1","timestamp":10.12,"response":{"url":"https://api.example.com/v1/login","status":200,"protocol":"h2","mimeType":"application/json","headers":{"Content-Type":"application/json","Set-Cookie":"session=supersecretcookie"},"body":"{\"access_token\":\"tok_secret_999\",\"ok\":true}"}}}"#,
            "\n",
            r#"{"method":"Network.webSocketCreated","params":{"requestId":"ws-1","timestamp":11.0,"url":"wss://api.example.com/v1/stream"}}"#,
            "\n",
            r#"{"method":"Network.webSocketFrameSent","params":{"requestId":"ws-1","timestamp":11.05,"response":{"opcode":1,"mask":true,"payloadData":"{\"op\":\"subscribe\"}"}}}"#,
            "\n",
            r#"{"method":"Network.webSocketFrameReceived","params":{"requestId":"ws-1","timestamp":11.20,"response":{"opcode":1,"mask":false,"payloadData":"{\"event\":\"tick\",\"n\":1}"}}}"#,
            "\n"
        );

        let exchanges = parse_cdp_events("session.cdp.ndjson", ndjson).unwrap();
        assert_eq!(exchanges.len(), 2);

        let http = &exchanges[0];
        assert_eq!(http.request.method, "POST");
        assert_eq!(http.request.protocol, TransportProtocol::Http2);
        assert_eq!(http.response.status, 200);
        assert!(!http.redactions.is_empty());

        let serialized = serde_json::to_string(&exchanges).unwrap();
        assert!(!serialized.contains("hunter2"));
        assert!(!serialized.contains("sk_live_secret123"));
        assert!(!serialized.contains("tok_secret_999"));
        assert!(!serialized.contains("supersecretcookie"));
        assert!(scan_for_unredacted_secrets(&serialized).is_empty());

        let ws = &exchanges[1];
        assert_eq!(ws.request.protocol, TransportProtocol::WebSocket);
        assert_eq!(ws.response.protocol, TransportProtocol::WebSocket);
        assert_eq!(ws.response.status, 101);
        assert_eq!(ws.response.stream_frames.len(), 2);
        assert_eq!(ws.response.stream_frames[0].direction, "client_to_server");
        assert_eq!(ws.response.stream_frames[0].offset_ms, 50);
        assert_eq!(ws.response.stream_frames[1].direction, "server_to_client");
        assert_eq!(ws.response.stream_frames[1].offset_ms, 200);
    }

    #[test]
    fn rejects_invalid_json_line() {
        let err = parse_cdp_events("bad.ndjson", "{not-json}\n").unwrap_err();
        assert_eq!(err.kind, ErrorKind::Usage);
    }
}
