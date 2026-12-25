use crate::cdp_protocol::parse_cdp_events;
use crate::stream::decode_ws_frame;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::WireExchange;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{ErrorKind as IoErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

/// A Chrome DevTools Protocol debuggable target returned by `GET /json/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpTarget {
    pub id: String,
    pub title: String,
    pub url: String,
    pub ws_debugger_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawCdpTarget {
    #[serde(default)]
    id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
    #[serde(rename = "webSocketDebuggerUrl")]
    ws_debugger_url: Option<String>,
}

/// Queries `GET /json/list` on a local Chrome `--remote-debugging-port` HTTP endpoint
/// and returns all discovered debuggable targets.
pub fn discover_cdp_targets(debug_http_base: &str) -> Result<Vec<CdpTarget>, ToolError> {
    let base = Url::parse(debug_http_base).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid CDP debug HTTP base URL `{debug_http_base}`: {e}"),
        )
    })?;

    if base.scheme() != "http" {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "unsupported CDP discovery scheme `{}`: expected `http`",
                base.scheme()
            ),
        ));
    }

    let host = base.host_str().ok_or_else(|| {
        ToolError::new(
            ErrorKind::Usage,
            format!("CDP debug URL `{debug_http_base}` is missing a host"),
        )
    })?;
    let port = base.port_or_known_default().unwrap_or(80);
    let addr = format!("{host}:{port}");

    let mut stream = TcpStream::connect(&addr).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to connect to CDP HTTP endpoint `{addr}`: {e}"),
        )
    })?;
    let timeout = Duration::from_secs(5);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let request = format!(
        "GET /json/list HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to write HTTP request to CDP endpoint `{addr}`: {e}"),
        )
    })?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to read HTTP response from CDP endpoint `{addr}`: {e}"),
        )
    })?;

    let header_end = find_header_end(&response).ok_or_else(|| {
        ToolError::new(
            ErrorKind::Network,
            "malformed HTTP response from CDP /json/list: missing header terminator",
        )
    })?;

    let header_str = String::from_utf8_lossy(&response[..header_end]);
    let status_line = header_str.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            ToolError::new(
                ErrorKind::Network,
                format!("malformed HTTP status line from CDP /json/list: `{status_line}`"),
            )
        })?;
    if !(200..300).contains(&status_code) {
        return Err(ToolError::new(
            ErrorKind::Network,
            format!("CDP /json/list returned HTTP status {status_code}"),
        ));
    }

    let is_chunked = header_str.lines().any(|line| {
        line.to_ascii_lowercase().starts_with("transfer-encoding:")
            && line.to_ascii_lowercase().contains("chunked")
    });
    let raw_body = &response[header_end + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    let raw_targets: Vec<RawCdpTarget> = serde_json::from_slice(&body_bytes).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to parse CDP /json/list JSON: {e}"),
        )
    })?;

    Ok(raw_targets
        .into_iter()
        .map(|t| CdpTarget {
            id: t.id,
            title: t.title,
            url: t.url,
            ws_debugger_url: t.ws_debugger_url,
        })
        .collect())
}

/// Connects to a live Chrome DevTools Protocol WebSocket debugger URL (`ws://...`),
/// performs an RFC 6455 HTTP Upgrade handshake, sends `{"id":1,"method":"Network.enable"}`,
/// reads up to `max_events` CDP event frames (or until `timeout_ms` elapses), and converts
/// them into correlated, pre-redacted [`WireExchange`] entries via [`parse_cdp_events`].
pub fn capture_cdp_websocket(
    ws_url: &str,
    max_events: usize,
    timeout_ms: u64,
) -> Result<Vec<WireExchange>, ToolError> {
    let parsed = Url::parse(ws_url).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid CDP WebSocket URL `{ws_url}`: {e}"),
        )
    })?;

    if parsed.scheme() != "ws" {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "unsupported CDP WebSocket scheme `{}`: expected `ws`",
                parsed.scheme()
            ),
        ));
    }

    let host = parsed.host_str().ok_or_else(|| {
        ToolError::new(
            ErrorKind::Usage,
            format!("CDP WebSocket URL `{ws_url}` is missing a host"),
        )
    })?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addr = format!("{host}:{port}");

    let path = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let request_target = if path.is_empty() { "/" } else { &path };

    let total_timeout = Duration::from_millis(timeout_ms.max(1));
    let deadline = Instant::now() + total_timeout;

    let mut stream = TcpStream::connect(&addr).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to connect to CDP WebSocket `{addr}`: {e}"),
        )
    })?;
    let _ = stream.set_read_timeout(Some(total_timeout));
    let _ = stream.set_write_timeout(Some(total_timeout));

    let ws_key = generate_ws_key(ws_url);
    let handshake = format!(
        "GET {request_target} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    stream.write_all(handshake.as_bytes()).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to send WebSocket upgrade request to `{addr}`: {e}"),
        )
    })?;

    // Read HTTP 101 response headers while preserving any trailing WebSocket frame bytes.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(ToolError::new(
                ErrorKind::Network,
                "timed out waiting for CDP WebSocket upgrade response",
            ));
        };
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
        let n = stream.read(&mut chunk).map_err(|e| {
            ToolError::new(
                ErrorKind::Network,
                format!("failed reading CDP WebSocket upgrade response: {e}"),
            )
        })?;
        if n == 0 {
            return Err(ToolError::new(
                ErrorKind::Network,
                "CDP WebSocket closed before completing HTTP 101 handshake",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 65_536 {
            return Err(ToolError::new(
                ErrorKind::Network,
                "CDP WebSocket handshake header exceeded 64 KiB",
            ));
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let status_line = header_str.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status_code != 101 {
        return Err(ToolError::new(
            ErrorKind::Network,
            format!(
                "CDP WebSocket handshake failed: expected HTTP 101, got `{status_line}`"
            ),
        ));
    }

    // Remove HTTP handshake headers, leaving any already-buffered WebSocket frame bytes.
    buf.drain(..header_end + 4);

    // Send RFC 6455 masked client text frame: {"id":1,"method":"Network.enable"}
    let enable_cmd = r#"{"id":1,"method":"Network.enable"}"#;
    let masked_frame = encode_masked_ws_text_frame(enable_cmd, [0x43, 0x44, 0x50, 0x21]);
    stream.write_all(&masked_frame).map_err(|e| {
        ToolError::new(
            ErrorKind::Network,
            format!("failed to send Network.enable over CDP WebSocket: {e}"),
        )
    })?;

    if max_events == 0 {
        return Ok(Vec::new());
    }

    let mut event_lines: Vec<String> = Vec::new();
    let mut closed = false;

    while event_lines.len() < max_events && !closed {
        // Drain all complete frames currently in `buf`.
        let mut need_more_bytes = false;
        while event_lines.len() < max_events {
            if buf.is_empty() {
                need_more_bytes = true;
                break;
            }
            match decode_ws_frame(&buf) {
                Ok((frame, consumed)) => {
                    buf.drain(..consumed);
                    match frame.frame_type.as_str() {
                        "text" => {
                            if let Ok(val) = serde_json::from_str::<Value>(&frame.payload)
                                && val.get("method").and_then(Value::as_str).is_some()
                            {
                                event_lines.push(frame.payload);
                            }
                        }
                        "close" => {
                            closed = true;
                            break;
                        }
                        _ => {}
                    }
                }
                Err(err) => {
                    if err.message.starts_with("truncated WebSocket frame") {
                        need_more_bytes = true;
                        break;
                    }
                    return Err(err);
                }
            }
        }

        if closed || event_lines.len() >= max_events {
            break;
        }

        if need_more_bytes {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        IoErrorKind::WouldBlock | IoErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(e) => {
                    return Err(ToolError::new(
                        ErrorKind::Network,
                        format!("error reading CDP WebSocket frames: {e}"),
                    ));
                }
            }
        }
    }

    if event_lines.is_empty() {
        return Ok(Vec::new());
    }

    let ndjson = event_lines.join("\n");
    parse_cdp_events(ws_url, &ndjson)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn generate_ws_key(seed: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    hasher.update(nanos.to_le_bytes());
    let digest = hasher.finalize();
    BASE64_STANDARD.encode(&digest[..16])
}

/// Encodes a masked RFC 6455 client-to-server WebSocket text frame (FIN=1, opcode=0x1).
fn encode_masked_ws_text_frame(payload: &str, mask: [u8; 4]) -> Vec<u8> {
    let data = payload.as_bytes();
    let mut out = Vec::with_capacity(data.len() + 14);
    out.push(0x81); // FIN=1, opcode=0x1 (text)
    if data.len() < 126 {
        out.push(0x80 | (data.len() as u8));
    } else if let Ok(len16) = u16::try_from(data.len()) {
        out.push(0x80 | 126);
        out.extend_from_slice(&len16.to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(data.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (idx, &byte) in data.iter().enumerate() {
        out.push(byte ^ mask[idx % 4]);
    }
    out
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, ToolError> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(ToolError::new(
                ErrorKind::Network,
                "malformed chunked HTTP body from CDP /json/list",
            ));
        };
        let size_line = String::from_utf8_lossy(&input[..crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|e| {
            ToolError::new(
                ErrorKind::Network,
                format!("invalid chunk size `{size_hex}` in CDP /json/list: {e}"),
            )
        })?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if chunk_len.checked_add(2).is_none_or(|need| input.len() < need) {
            return Err(ToolError::new(
                ErrorKind::Network,
                "truncated chunked HTTP body from CDP /json/list",
            ));
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::encode_ws_text_frame;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn discover_and_capture_live_cdp_websocket_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let ws_path = "/devtools/page/TEST-TARGET-1";
        let ws_url = format!("ws://127.0.0.1:{port}{ws_path}");
        let ws_url_server = ws_url.clone();

        let server = thread::spawn(move || {
            // Connection 1: GET /json/list
            let (mut s1, _) = listener.accept().unwrap();
            let mut req1 = [0u8; 2048];
            let n1 = s1.read(&mut req1).unwrap();
            let req1_str = String::from_utf8_lossy(&req1[..n1]);
            assert!(req1_str.starts_with("GET /json/list HTTP/1.1"));

            let targets_json = serde_json::json!([
                {
                    "id": "TEST-TARGET-1",
                    "title": "Demo App",
                    "url": "https://app.example.test/dashboard",
                    "webSocketDebuggerUrl": ws_url_server
                }
            ])
            .to_string();
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                targets_json.len(),
                targets_json
            );
            s1.write_all(resp1.as_bytes()).unwrap();
            drop(s1);

            // Connection 2: WebSocket upgrade + Network.enable + CDP Network events
            let (mut s2, _) = listener.accept().unwrap();
            let mut req2 = [0u8; 2048];
            let n2 = s2.read(&mut req2).unwrap();
            let req2_str = String::from_utf8_lossy(&req2[..n2]);
            assert!(req2_str.contains(&format!("GET {ws_path} HTTP/1.1")));
            assert!(req2_str.to_ascii_lowercase().contains("upgrade: websocket"));
            assert!(req2_str.contains("Sec-WebSocket-Key:"));

            let upgrade_resp = "HTTP/1.1 101 Switching Protocols\r\n\
                                Upgrade: websocket\r\n\
                                Connection: Upgrade\r\n\
                                Sec-WebSocket-Accept: dummy-accept\r\n\r\n";
            s2.write_all(upgrade_resp.as_bytes()).unwrap();

            // Read and verify client's masked Network.enable command.
            let mut cmd_buf = [0u8; 512];
            let n_cmd = s2.read(&mut cmd_buf).unwrap();
            let (cmd_frame, _) = decode_ws_frame(&cmd_buf[..n_cmd]).unwrap();
            assert_eq!(cmd_frame.direction, "client_to_server");
            assert_eq!(cmd_frame.payload, r#"{"id":1,"method":"Network.enable"}"#);

            // Send command ack (should be ignored as non-event), then request + response events.
            let ack = r#"{"id":1,"result":{}}"#;
            let req_ev = serde_json::json!({
                "method": "Network.requestWillBeSent",
                "params": {
                    "requestId": "req-42",
                    "timestamp": 100.0,
                    "wallTime": 1700000000.0,
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.test/v1/profile",
                        "headers": {
                            "Authorization": "Bearer super_secret_live_cdp_token_99999",
                            "Accept": "application/json"
                        }
                    }
                }
            })
            .to_string();
            let res_ev = serde_json::json!({
                "method": "Network.responseReceived",
                "params": {
                    "requestId": "req-42",
                    "timestamp": 100.125,
                    "response": {
                        "url": "https://api.example.test/v1/profile",
                        "status": 200,
                        "protocol": "h2",
                        "mimeType": "application/json",
                        "headers": {
                            "content-type": "application/json"
                        }
                    }
                }
            })
            .to_string();

            s2.write_all(&encode_ws_text_frame(ack)).unwrap();
            s2.write_all(&encode_ws_text_frame(&req_ev)).unwrap();
            s2.write_all(&encode_ws_text_frame(&res_ev)).unwrap();
        });

        let targets = discover_cdp_targets(&format!("http://127.0.0.1:{port}")).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].id, "TEST-TARGET-1");
        assert_eq!(targets[0].title, "Demo App");
        assert_eq!(targets[0].ws_debugger_url.as_deref(), Some(ws_url.as_str()));

        let exchanges = capture_cdp_websocket(&ws_url, 2, 2000).unwrap();
        server.join().unwrap();

        assert_eq!(exchanges.len(), 1);
        let ex = &exchanges[0];
        assert_eq!(ex.request.method, "GET");
        assert_eq!(ex.request.url, "https://api.example.test/v1/profile");
        assert_eq!(ex.response.status, 200);

        // Verify Redactor scrubbed the Bearer token before returning.
        let auth = ex
            .request
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("authorization"))
            .unwrap();
        assert!(
            !auth.value.contains("super_secret_live_cdp_token_99999"),
            "Authorization header was not redacted: {}",
            auth.value
        );
    }

    #[test]
    fn decode_chunked_body_rejects_overflow_chunk_size() {
        let huge = format!("{:x}\r\nabc", usize::MAX);
        let err = decode_chunked_body(huge.as_bytes()).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Network);

        let near_max = format!("{:x}\r\nabc", usize::MAX - 1);
        let err2 = decode_chunked_body(near_max.as_bytes()).unwrap_err();
        assert_eq!(err2.kind, ErrorKind::Network);
    }
}
