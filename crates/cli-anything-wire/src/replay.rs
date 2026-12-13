use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::{OrderedHeader, TransportProtocol, WireBody, WireExchange, WireRequest};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Synthetic fault injected by the replay server during chaos testing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChaosFault {
    pub step_index: usize,
    pub status: u16,
    pub retry_after_secs: Option<u64>,
    pub body: String,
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
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        if let Some(req) = read_raw_http1_request(&mut stream) {
                            if let Ok(mut guard) = rec_bg.lock() {
                                guard.push(req.clone());
                            }
                            if let Some(fault) = chaos.iter().find(|f| f.step_index == step) {
                                write_chaos_response(&mut stream, fault);
                            } else if let Some(ex) = find_matching_exchange(&exchanges, step, &req) {
                                write_recorded_response(&mut stream, ex);
                            } else {
                                write_not_found(&mut stream, &req);
                            }
                            step += 1;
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
}
