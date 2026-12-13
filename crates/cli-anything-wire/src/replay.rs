use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::{OrderedHeader, TransportProtocol, WireBody, WireExchange, WireRequest};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Synthetic fault injected by the replay server during chaos testing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChaosFault {
    pub step_index: usize,
    pub status: u16,
    pub retry_after_secs: Option<u64>,
    pub body: String,
    /// When set, declares the full `Content-Length` of the response body, writes only
    /// the first `N` bytes, and closes the TCP connection early to test truncated-stream handling.
    #[serde(default)]
    pub truncate_bytes: Option<usize>,
    /// When true, returns `401 Unauthorized` on the first hit of `step_index`, then
    /// serves the real recorded response on retry after token refresh.
    #[serde(default)]
    pub auth_expiry_once: bool,
}

impl ChaosFault {
    /// Creates a `429 Too Many Requests` fault with an explicit `Retry-After` header.
    pub fn rate_limit(step_index: usize, retry_after_secs: u64, body: impl Into<String>) -> Self {
        Self {
            step_index,
            status: 429,
            retry_after_secs: Some(retry_after_secs),
            body: body.into(),
            truncate_bytes: None,
            auth_expiry_once: false,
        }
    }

    /// Creates a truncated-body fault that declares full `Content-Length` but closes the
    /// connection after `truncate_bytes` bytes of payload.
    pub fn truncated_body(
        step_index: usize,
        truncate_bytes: usize,
        body: impl Into<String>,
    ) -> Self {
        Self {
            step_index,
            status: 200,
            retry_after_secs: None,
            body: body.into(),
            truncate_bytes: Some(truncate_bytes),
            auth_expiry_once: false,
        }
    }

    /// Creates a stateful mid-flow auth expiry fault: first hit of `step_index` returns
    /// `401 Unauthorized`, and the subsequent retry serves the recorded response.
    pub fn mid_flow_auth_expiry(step_index: usize) -> Self {
        Self {
            step_index,
            status: 401,
            retry_after_secs: None,
            body: r#"{"error":"token_expired"}"#.to_string(),
            truncate_bytes: None,
            auth_expiry_once: true,
        }
    }
}

/// Pure-Rust local HTTP/1.1 stateful replay & wire-capture server built directly on
/// `TcpListener` so incoming header casing, header order, and raw request targets are
/// recorded verbatim without framework normalization.
pub struct ReplayServer {
    exchanges: Vec<WireExchange>,
    chaos: Vec<ChaosFault>,
}

/// Handle to a running background [`ReplayServer`].
pub struct ReplayServerHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    recorded: Arc<Mutex<Vec<WireRequest>>>,
    thread: Option<JoinHandle<()>>,
}

impl ReplayServer {
    pub fn new(exchanges: Vec<WireExchange>) -> Self {
        Self {
            exchanges,
            chaos: Vec::new(),
        }
    }

    pub fn with_chaos(mut self, chaos: Vec<ChaosFault>) -> Self {
        self.chaos = chaos;
        self
    }

    /// Starts listening on `127.0.0.1:0` (ephemeral OS-assigned port).
    pub fn start(self) -> Result<ReplayServerHandle, ToolError> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
            ToolError::new(ErrorKind::Network, format!("failed to bind replay server: {e}"))
        })?;
        listener.set_nonblocking(true).map_err(|e| {
            ToolError::new(ErrorKind::Network, format!("failed to configure replay socket: {e}"))
        })?;
        let addr = listener.local_addr().map_err(|e| {
            ToolError::new(ErrorKind::Network, format!("failed to read replay addr: {e}"))
        })?;

        let stop = Arc::new(AtomicBool::new(false));
        let recorded = Arc::new(Mutex::new(Vec::new()));

        let stop_bg = Arc::clone(&stop);
        let rec_bg = Arc::clone(&recorded);
        let exchanges = self.exchanges;
        let chaos = self.chaos;

        let thread = thread::spawn(move || {
            let mut step = 0usize;
            let mut fired_auth_expiry: HashSet<usize> = HashSet::new();
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        if let Some(req) = read_raw_http1_request(&mut stream) {
                            if let Ok(mut guard) = rec_bg.lock() {
                                guard.push(req.clone());
                            }
                            let matched_fault = chaos.iter().find(|f| f.step_index == step);
                            let mut advance_step = true;
                            if let Some(fault) = matched_fault {
                                if fault.auth_expiry_once {
                                    if fired_auth_expiry.insert(step) {
                                        write_auth_expiry_response(&mut stream, fault);
                                        advance_step = false;
                                    } else if let Some(ex) =
                                        find_matching_exchange(&exchanges, step, &req)
                                    {
                                        write_recorded_response(&mut stream, ex);
                                    } else {
                                        write_not_found(&mut stream, &req);
                                    }
                                } else if let Some(truncate_n) = fault.truncate_bytes {
                                    let fallback_ex =
                                        find_matching_exchange(&exchanges, step, &req);
                                    write_truncated_response(
                                        &mut stream,
                                        fault,
                                        fallback_ex,
                                        truncate_n,
                                    );
                                } else {
                                    write_chaos_response(&mut stream, fault);
                                }
                            } else if let Some(ex) =
                                find_matching_exchange(&exchanges, step, &req)
                            {
                                write_recorded_response(&mut stream, ex);
                            } else {
                                write_not_found(&mut stream, &req);
                            }
                            if advance_step {
                                step += 1;
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(ReplayServerHandle {
            addr,
            stop,
            recorded,
            thread: Some(thread),
        })
    }
}

impl ReplayServerHandle {
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn recorded_requests(&self) -> Vec<WireRequest> {
        self.recorded
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn shutdown(mut self) -> Vec<WireRequest> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.recorded_requests()
    }
}

impl Drop for ReplayServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn find_matching_exchange<'a>(
    exchanges: &'a [WireExchange],
    step: usize,
    req: &WireRequest,
) -> Option<&'a WireExchange> {
    // Prefer exact sequential match first, then fallback to method + path match.
    if let Some(ex) = exchanges.get(step)
        && ex.request.method == req.method
        && extract_path_and_query(&ex.request.url) == req.url
    {
        return Some(ex);
    }
    exchanges.iter().find(|ex| {
        ex.request.method == req.method
            && extract_path_and_query(&ex.request.url) == req.url
    })
}

fn extract_path_and_query(raw: &str) -> String {
    if let Ok(u) = url::Url::parse(raw) {
        match u.query() {
            Some(q) => format!("{}?{q}", u.path()),
            None => u.path().to_string(),
        }
    } else {
        raw.to_string()
    }
}

fn read_raw_http1_request(stream: &mut TcpStream) -> Option<WireRequest> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();

    let mut headers = Vec::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let val_trimmed = val.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_len = val_trimmed.parse().unwrap_or(0);
            }
            headers.push(OrderedHeader::new(name.to_string(), val_trimmed));
        }
    }

    let body = if content_len > 0 {
        let mut buf = vec![0u8; content_len];
        reader.read_exact(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf).into_owned();
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            WireBody::Json {
                value,
                raw: Some(text),
            }
        } else {
            WireBody::Text {
                media_type: None,
                text,
            }
        }
    } else {
        WireBody::Empty
    };

    Some(WireRequest {
        method,
        url: target,
        protocol: TransportProtocol::Http11,
        headers,
        content_encoding: cli_anything_ir::ContentEncoding::Identity,
        body,
    })
}

fn write_recorded_response(stream: &mut TcpStream, ex: &WireExchange) {
    let is_sse = !ex.response.stream_frames.is_empty();
    let body_bytes = if is_sse {
        crate::stream::render_sse_frames(&ex.response.stream_frames).into_bytes()
    } else {
        match &ex.response.body {
            WireBody::Empty => Vec::new(),
            WireBody::Json { value, raw } => raw
                .clone()
                .unwrap_or_else(|| serde_json::to_string(value).unwrap_or_default())
                .into_bytes(),
            WireBody::Text { text, .. } => text.as_bytes().to_vec(),
            _ => Vec::new(),
        }
    };
    let mut head = format!("HTTP/1.1 {} OK\r\n", ex.response.status);
    let mut has_len = false;
    let mut has_ct = false;
    for h in &ex.response.headers {
        if h.name.eq_ignore_ascii_case("content-length") {
            has_len = true;
            head.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        } else if h.name.eq_ignore_ascii_case("content-type") {
            has_ct = true;
            if is_sse {
                head.push_str("Content-Type: text/event-stream\r\n");
            } else {
                head.push_str(&format!("{}: {}\r\n", h.name, h.value));
            }
        } else if !h.name.eq_ignore_ascii_case("transfer-encoding") {
            head.push_str(&format!("{}: {}\r\n", h.name, h.value));
        }
    }
    if is_sse && !has_ct {
        head.push_str("Content-Type: text/event-stream\r\n");
    }
    if !has_len {
        head.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body_bytes);
    let _ = stream.flush();
}

fn write_chaos_response(stream: &mut TcpStream, fault: &ChaosFault) {
    let mut head = format!(
        "HTTP/1.1 {} Chaos\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        fault.status,
        fault.body.len()
    );
    if let Some(secs) = fault.retry_after_secs {
        head.push_str(&format!("Retry-After: {secs}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(fault.body.as_bytes());
    let _ = stream.flush();
}

fn write_auth_expiry_response(stream: &mut TcpStream, fault: &ChaosFault) {
    let body = if fault.body.is_empty() {
        r#"{"error":"token_expired"}"#
    } else {
        fault.body.as_str()
    };
    let head = format!(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nWWW-Authenticate: Bearer error=\"invalid_token\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn write_truncated_response(
    stream: &mut TcpStream,
    fault: &ChaosFault,
    fallback_ex: Option<&WireExchange>,
    truncate_n: usize,
) {
    let (status, full_body): (u16, Vec<u8>) = if !fault.body.is_empty() {
        let s = if fault.status == 0 { 200 } else { fault.status };
        (s, fault.body.as_bytes().to_vec())
    } else if let Some(ex) = fallback_ex {
        let body_bytes = match &ex.response.body {
            WireBody::Empty => Vec::new(),
            WireBody::Json { value, raw } => raw
                .clone()
                .unwrap_or_else(|| serde_json::to_string(value).unwrap_or_default())
                .into_bytes(),
            WireBody::Text { text, .. } => text.as_bytes().to_vec(),
            _ => Vec::new(),
        };
        (ex.response.status, body_bytes)
    } else {
        let s = if fault.status == 0 { 200 } else { fault.status };
        (s, Vec::new())
    };

    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        full_body.len()
    );
    let cut = truncate_n.min(full_body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&full_body[..cut]);
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

fn write_not_found(stream: &mut TcpStream, req: &WireRequest) {
    let body = format!(
        "{{\"error\":\"unmatched_cassette_request\",\"method\":\"{}\",\"target\":\"{}\"}}",
        req.method, req.url
    );
    let head = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::har::{HarImportOptions, parse_har_1_2};
    use cli_anything_ir::{ContentEncoding, StreamFrame, WireResponse};

    #[test]
    fn replay_server_serves_and_records_exact_wire_request() {
        let har = include_str!("../../../fixtures/sample-todo.har");
        let exchanges = parse_har_1_2("sample-todo.har", har, &HarImportOptions::default()).unwrap();
        let handle = ReplayServer::new(exchanges).start().unwrap();
        let addr = handle.base_url().replace("http://", "");

        let mut client = TcpStream::connect(addr).unwrap();
        let raw_req = "GET /v1/todos?limit=10&cursor=cur_001 HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nX-Client-Version: 2.4.1\r\n\r\n";
        client.write_all(raw_req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();

        assert!(resp.starts_with("HTTP/1.1 200"));
        assert!(resp.contains("todo_101"));

        let recorded = handle.shutdown();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, "GET");
        assert_eq!(recorded[0].url, "/v1/todos?limit=10&cursor=cur_001");
        assert_eq!(recorded[0].headers[2].name, "X-Client-Version");
    }

    #[test]
    fn replay_server_streams_sse_frames_when_present() {
        let sse_exchange = WireExchange {
            id: "ex_sse_1".to_string(),
            evidence_id: None,
            captured_at: None,
            request: WireRequest {
                method: "GET".to_string(),
                url: "http://example.com/v1/events".to_string(),
                protocol: TransportProtocol::Http11,
                headers: vec![OrderedHeader::new("Accept", "text/event-stream")],
                content_encoding: ContentEncoding::Identity,
                body: WireBody::Empty,
            },
            response: WireResponse {
                status: 200,
                protocol: TransportProtocol::Sse,
                headers: Vec::new(),
                content_encoding: ContentEncoding::Identity,
                body: WireBody::Empty,
                stream_frames: vec![
                    StreamFrame {
                        direction: "server_to_client".to_string(),
                        frame_type: "token".to_string(),
                        payload: "hello".to_string(),
                        offset_ms: 0,
                    },
                    StreamFrame {
                        direction: "server_to_client".to_string(),
                        frame_type: "message".to_string(),
                        payload: "[DONE]".to_string(),
                        offset_ms: 0,
                    },
                ],
            },
            redactions: Vec::new(),
            volatile_pointers: Vec::new(),
        };

        let handle = ReplayServer::new(vec![sse_exchange]).start().unwrap();
        let addr = handle.base_url().replace("http://", "");

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"GET /v1/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();

        assert!(resp.contains("Content-Type: text/event-stream"));
        assert!(resp.contains("event: token\ndata: hello\n\n"));
        assert!(resp.contains("data: [DONE]\n\n"));

        handle.shutdown();
    }

    fn send_http1_get(addr: &str, path: &str, auth: Option<&str>) -> String {
        let mut client = TcpStream::connect(addr).unwrap();
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n");
        if let Some(token) = auth {
            req.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        req.push_str("\r\n");
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        resp
    }

    #[test]
    fn chaos_rate_limit_429_with_retry_after() {
        let har = include_str!("../../../fixtures/sample-todo.har");
        let exchanges = parse_har_1_2("sample-todo.har", har, &HarImportOptions::default()).unwrap();
        let faults = vec![ChaosFault::rate_limit(0, 7, r#"{"error":"rate_limited"}"#)];
        let handle = ReplayServer::new(exchanges)
            .with_chaos(faults)
            .start()
            .unwrap();
        let addr = handle.base_url().replace("http://", "");

        let resp = send_http1_get(&addr, "/v1/todos?limit=10&cursor=cur_001", None);
        assert!(resp.starts_with("HTTP/1.1 429"));
        assert!(resp.contains("Retry-After: 7\r\n"));
        assert!(resp.contains("rate_limited"));

        handle.shutdown();
    }

    #[test]
    fn chaos_truncated_body_declares_full_length_and_closes_early() {
        let har = include_str!("../../../fixtures/sample-todo.har");
        let exchanges = parse_har_1_2("sample-todo.har", har, &HarImportOptions::default()).unwrap();
        let full_payload = r#"{"items":["alpha","beta","gamma","delta"]}"#;
        let faults = vec![ChaosFault::truncated_body(0, 12, full_payload)];
        let handle = ReplayServer::new(exchanges)
            .with_chaos(faults)
            .start()
            .unwrap();
        let addr = handle.base_url().replace("http://", "");

        let resp = send_http1_get(&addr, "/v1/todos?limit=10&cursor=cur_001", None);
        let (head, body) = resp.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"));
        assert!(head.contains(&format!("Content-Length: {}", full_payload.len())));
        assert_eq!(body.len(), 12);
        assert_eq!(body, &full_payload[..12]);

        handle.shutdown();
    }

    #[test]
    fn chaos_mid_flow_auth_expiry_returns_401_once_then_serves_recorded_response() {
        let har = include_str!("../../../fixtures/sample-todo.har");
        let exchanges = parse_har_1_2("sample-todo.har", har, &HarImportOptions::default()).unwrap();
        let faults = vec![ChaosFault::mid_flow_auth_expiry(0)];
        let handle = ReplayServer::new(exchanges)
            .with_chaos(faults)
            .start()
            .unwrap();
        let addr = handle.base_url().replace("http://", "");

        let first = send_http1_get(
            &addr,
            "/v1/todos?limit=10&cursor=cur_001",
            Some("expired_token"),
        );
        assert!(first.starts_with("HTTP/1.1 401 Unauthorized"));
        assert!(first.contains("token_expired"));

        let retry = send_http1_get(
            &addr,
            "/v1/todos?limit=10&cursor=cur_001",
            Some("refreshed_token"),
        );
        assert!(retry.starts_with("HTTP/1.1 200"));
        assert!(retry.contains("todo_101"));

        let recorded = handle.shutdown();
        assert_eq!(recorded.len(), 2);
    }
}
