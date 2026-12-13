use crate::redact::Redactor;
use crate::stream::parse_sse_frames;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cli_anything_evidence::{ErrorKind, EvidenceId, ToolError};
use cli_anything_ir::{
    ContentEncoding, OrderedHeader, TransportProtocol, WireBody, WireExchange, WireRequest,
    WireResponse,
};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Pure-Rust HTTP/1.1 reverse/capture proxy that forwards traffic to an upstream server,
/// preserves raw ordered headers and encodings, decompresses gzip/deflate payloads for
/// inspection, and scrubs secrets via [`Redactor`] before storing captured exchanges.
#[derive(Debug, Clone)]
pub struct CaptureProxy {
    upstream: String,
}

/// Handle to a running background [`CaptureProxy`].
pub struct CaptureProxyHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    captured: Arc<Mutex<Vec<WireExchange>>>,
    thread: Option<JoinHandle<()>>,
}

impl CaptureProxy {
    pub fn new(upstream: impl Into<String>) -> Self {
        Self {
            upstream: upstream.into(),
        }
    }

    /// Starts listening on `127.0.0.1:0` (ephemeral OS-assigned port).
    pub fn start(self) -> Result<CaptureProxyHandle, ToolError> {
        self.start_on("127.0.0.1:0")
    }

    /// Starts listening on an explicit local address (e.g. `127.0.0.1:8080`).
    pub fn start_on(self, listen_addr: &str) -> Result<CaptureProxyHandle, ToolError> {
        let upstream_endpoint = parse_upstream_endpoint(&self.upstream)?;
        let listener = TcpListener::bind(listen_addr).map_err(|e| {
            ToolError::new(
                ErrorKind::Network,
                format!("failed to bind capture proxy on {listen_addr}: {e}"),
            )
        })?;
        listener.set_nonblocking(true).map_err(|e| {
            ToolError::new(
                ErrorKind::Network,
                format!("failed to configure capture proxy socket: {e}"),
            )
        })?;
        let addr = listener.local_addr().map_err(|e| {
            ToolError::new(
                ErrorKind::Network,
                format!("failed to read capture proxy local addr: {e}"),
            )
        })?;

        let stop = Arc::new(AtomicBool::new(false));
        let captured = Arc::new(Mutex::new(Vec::new()));
        let stop_bg = Arc::clone(&stop);
        let cap_bg = Arc::clone(&captured);
        let upstream_origin = self.upstream;

        let thread = thread::spawn(move || {
            let mut redactor = Redactor::new();
            let mut seq = 0usize;
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        let _ = client.set_nonblocking(false);
                        let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
                        if let Some(mut ex) = handle_proxy_connection(
                            &mut client,
                            &upstream_endpoint,
                            &upstream_origin,
                            seq + 1,
                        ) {
                            seq += 1;
                            redactor.scrub_exchange(&mut ex);
                            if let Ok(mut guard) = cap_bg.lock() {
                                guard.push(ex);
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

        Ok(CaptureProxyHandle {
            addr,
            stop,
            captured,
            thread: Some(thread),
        })
    }
}

impl CaptureProxyHandle {
    pub fn listen_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn captured_exchanges(&self) -> Vec<WireExchange> {
        self.captured
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn shutdown(mut self) -> Vec<WireExchange> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.captured_exchanges()
    }
}

impl Drop for CaptureProxyHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[derive(Debug, Clone)]
struct UpstreamEndpoint {
    connect_addr: String,
    host_header: String,
    base_url: String,
}

fn parse_upstream_endpoint(raw: &str) -> Result<UpstreamEndpoint, ToolError> {
    let normalized = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };
    let parsed = url::Url::parse(&normalized).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid capture proxy upstream URL '{raw}': {e}"),
        )
    })?;
    let host = parsed.host_str().ok_or_else(|| {
        ToolError::new(
            ErrorKind::Usage,
            format!("capture proxy upstream URL missing host: '{raw}'"),
        )
    })?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let host_header = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let base_url = format!("{}://{host_header}", parsed.scheme());
    Ok(UpstreamEndpoint {
        connect_addr: format!("{host}:{port}"),
        host_header,
        base_url,
    })
}

struct RawHttpRequest {
    method: String,
    target: String,
    headers: Vec<OrderedHeader>,
    body: Vec<u8>,
}

struct RawHttpResponse {
    status: u16,
    reason: String,
    headers: Vec<OrderedHeader>,
    body: Vec<u8>,
}

fn handle_proxy_connection(
    client: &mut TcpStream,
    upstream: &UpstreamEndpoint,
    upstream_origin: &str,
    seq: usize,
) -> Option<WireExchange> {
    let req = read_http1_request(client)?;

    let mut upstream_stream = match TcpStream::connect(&upstream.connect_addr) {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("{{\"error\":\"upstream_connect_failed\",\"detail\":\"{e}\"}}");
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = client.write_all(resp.as_bytes());
            let _ = client.flush();
            return None;
        }
    };
    let _ = upstream_stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = upstream_stream.set_write_timeout(Some(Duration::from_secs(5)));

    // Forward request to upstream preserving original header ordering & casing.
    let mut forward_head = format!("{} {} HTTP/1.1\r\n", req.method, req.target);
    let mut saw_host = false;
    let mut saw_conn = false;
    for h in &req.headers {
        if h.name.eq_ignore_ascii_case("host") {
            saw_host = true;
            forward_head.push_str(&format!("{}: {}\r\n", h.name, upstream.host_header));
        } else if h.name.eq_ignore_ascii_case("connection") {
            saw_conn = true;
            forward_head.push_str("Connection: close\r\n");
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            // We decoded chunked request bodies into raw bytes; emit explicit Content-Length.
            continue;
        } else if h.name.eq_ignore_ascii_case("content-length") {
            continue;
        } else {
            forward_head.push_str(&format!("{}: {}\r\n", h.name, h.value));
        }
    }
    if !saw_host {
        forward_head.push_str(&format!("Host: {}\r\n", upstream.host_header));
    }
    if !req.body.is_empty() {
        forward_head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    if !saw_conn {
        forward_head.push_str("Connection: close\r\n");
    }
    forward_head.push_str("\r\n");

    upstream_stream.write_all(forward_head.as_bytes()).ok()?;
    if !req.body.is_empty() {
        upstream_stream.write_all(&req.body).ok()?;
    }
    upstream_stream.flush().ok()?;

    let resp = read_http1_response(&mut upstream_stream)?;

    // Relay response verbatim back to client.
    let mut client_head = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    let mut wrote_len = false;
    for h in &resp.headers {
        if h.name.eq_ignore_ascii_case("transfer-encoding")
            || h.name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            wrote_len = true;
            client_head.push_str(&format!("{}: {}\r\n", h.name, resp.body.len()));
        } else {
            client_head.push_str(&format!("{}: {}\r\n", h.name, h.value));
        }
    }
    if !wrote_len {
        client_head.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    }
    client_head.push_str("Connection: close\r\n\r\n");
    let _ = client.write_all(client_head.as_bytes());
    if !resp.body.is_empty() {
        let _ = client.write_all(&resp.body);
    }
    let _ = client.flush();

    let req_encoding = detect_content_encoding(&req.headers);
    let resp_encoding = detect_content_encoding(&resp.headers);

    let req_decoded = decompress_body(&req.body, req_encoding);
    let resp_decoded = decompress_body(&resp.body, resp_encoding);

    let req_ct = header_ci(&req.headers, "content-type");
    let resp_ct = header_ci(&resp.headers, "content-type");

    let req_body = decode_wire_body(&req_decoded, req_ct);
    let resp_body = decode_wire_body(&resp_decoded, resp_ct);

    let stream_frames = if resp_ct
        .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false)
    {
        let text = String::from_utf8_lossy(&resp_decoded);
        parse_sse_frames(&text)
    } else {
        Vec::new()
    };

    let full_url = if req.target.starts_with("http://") || req.target.starts_with("https://") {
        req.target.clone()
    } else {
        format!("{}{}", upstream.base_url.trim_end_matches('/'), req.target)
    };

    let locator = format!("{upstream_origin}#proxy[{seq}]");
    let evidence_id = EvidenceId::from_material(
        "local_proxy",
        &locator,
        format!("{} {}", req.method, full_url).as_bytes(),
    );

    Some(WireExchange {
        id: format!("proxy_{seq:04}"),
        evidence_id: Some(evidence_id),
        captured_at: None,
        request: WireRequest {
            method: req.method,
            url: full_url,
            protocol: TransportProtocol::Http11,
            headers: req.headers,
            content_encoding: req_encoding,
            body: req_body,
        },
        response: WireResponse {
            status: resp.status,
            protocol: TransportProtocol::Http11,
            headers: resp.headers,
            content_encoding: resp_encoding,
            body: resp_body,
            stream_frames,
        },
        redactions: Vec::new(),
        volatile_pointers: Vec::new(),
    })
}

fn read_http1_request(stream: &mut TcpStream) -> Option<RawHttpRequest> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let method = parts[0].to_ascii_uppercase();
    let target = parts[1].to_string();

    let (headers, content_len, is_chunked) = read_headers(&mut reader)?;
    let body = if is_chunked {
        read_chunked_body(&mut reader).ok()?
    } else if let Some(len) = content_len {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).ok()?;
        buf
    } else {
        Vec::new()
    };

    Some(RawHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn read_http1_response(stream: &mut TcpStream) -> Option<RawHttpResponse> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).ok()? == 0 {
        return None;
    }
    let trimmed = status_line.trim_end_matches(['\r', '\n']);
    let mut split = trimmed.splitn(3, ' ');
    let _version = split.next()?;
    let status: u16 = split.next()?.parse().ok()?;
    let reason = split.next().unwrap_or("OK").to_string();

    let (headers, content_len, is_chunked) = read_headers(&mut reader)?;
    let body = if is_chunked {
        read_chunked_body(&mut reader).ok()?
    } else if let Some(len) = content_len {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).ok()?;
        buf
    } else {
        let mut buf = Vec::new();
        let _ = reader.read_to_end(&mut buf);
        buf
    };

    Some(RawHttpResponse {
        status,
        reason,
        headers,
        body,
    })
}

fn read_headers<R: BufRead>(
    reader: &mut R,
) -> Option<(Vec<OrderedHeader>, Option<usize>, bool)> {
    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;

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
                content_len = val_trimmed.parse::<usize>().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val_trimmed.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push(OrderedHeader::new(name.to_string(), val_trimmed));
        }
    }

    Some((headers, content_len, is_chunked))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line)? == 0 {
            break;
        }
        let hex_part = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(hex_part, 16).unwrap_or(0);
        if chunk_size == 0 {
            // Drain trailing CRLF / trailer headers.
            let mut trailer = String::new();
            let _ = reader.read_line(&mut trailer);
            break;
        }
        let mut chunk = vec![0u8; chunk_size];
        reader.read_exact(&mut chunk)?;
        out.extend_from_slice(&chunk);
        // Consume trailing CRLF after chunk payload.
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(out)
}

pub(crate) fn detect_content_encoding(headers: &[OrderedHeader]) -> ContentEncoding {
    let val = header_ci(headers, "content-encoding").map(str::to_ascii_lowercase);
    match val.as_deref() {
        Some(v) if v.contains("zstd") => ContentEncoding::Zstd,
        Some(v) if v.contains("br") => ContentEncoding::Brotli,
        Some(v) if v.contains("gzip") => ContentEncoding::Gzip,
        Some(v) if v.contains("deflate") => ContentEncoding::Deflate,
        _ => ContentEncoding::Identity,
    }
}

pub(crate) fn decompress_body(raw: &[u8], encoding: ContentEncoding) -> Vec<u8> {
    match encoding {
        ContentEncoding::Gzip => {
            let mut decoder = GzDecoder::new(raw);
            let mut out = Vec::new();
            if decoder.read_to_end(&mut out).is_ok() {
                out
            } else {
                raw.to_vec()
            }
        }
        ContentEncoding::Deflate => {
            let mut zlib = ZlibDecoder::new(raw);
            let mut out = Vec::new();
            if zlib.read_to_end(&mut out).is_ok() {
                return out;
            }
            let mut raw_deflate = DeflateDecoder::new(raw);
            out.clear();
            if raw_deflate.read_to_end(&mut out).is_ok() {
                out
            } else {
                raw.to_vec()
            }
        }
        _ => raw.to_vec(),
    }
}

pub(crate) fn decode_wire_body(bytes: &[u8], content_type: Option<&str>) -> WireBody {
    if bytes.is_empty() {
        return WireBody::Empty;
    }
    let ct_lower = content_type.unwrap_or("").to_ascii_lowercase();
    if ct_lower.contains("application/x-www-form-urlencoded")
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        let fields: Vec<(String, String)> = url::form_urlencoded::parse(bytes)
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        return WireBody::FormUrlEncoded {
            fields,
            raw: Some(text.to_string()),
        };
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim_start();
        if (ct_lower.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed)
        {
            return WireBody::Json {
                value,
                raw: Some(text.to_string()),
            };
        }
        return WireBody::Text {
            media_type: content_type.map(ToString::to_string),
            text: text.to_string(),
        };
    }
    WireBody::Binary {
        media_type: content_type
            .unwrap_or("application/octet-stream")
            .to_string(),
        raw_b64: BASE64_STANDARD.encode(bytes),
    }
}

fn header_ci<'a>(headers: &'a [OrderedHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::scan_for_unredacted_secrets;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    #[test]
    fn capture_proxy_forwards_decompresses_gzip_and_scrubs_secrets() {
        // Spin up a tiny upstream server returning gzipped JSON.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_thread = thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream_listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let json_body = r#"{"ok":true,"access_token":"super_secret_token_value_123"}"#;
                let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
                encoder.write_all(json_body.as_bytes()).unwrap();
                let gz = encoder.finish().unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gz.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&gz);
                let _ = stream.flush();
            }
        });

        let proxy = CaptureProxy::new(format!("http://{upstream_addr}"))
            .start()
            .unwrap();
        let proxy_addr = proxy.listen_url().replace("http://", "");

        let mut client = TcpStream::connect(proxy_addr).unwrap();
        let req = "GET /v1/profile?api_key=live_key_abc HTTP/1.1\r\n\
                   Host: localhost\r\n\
                   Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzEifQ.sig123456\r\n\
                   X-Custom-Order: first\r\n\
                   \r\n";
        client.write_all(req.as_bytes()).unwrap();
        let mut resp_bytes = Vec::new();
        client.read_to_end(&mut resp_bytes).unwrap();
        assert!(String::from_utf8_lossy(&resp_bytes).starts_with("HTTP/1.1 200 OK"));

        let exchanges = proxy.shutdown();
        let _ = upstream_thread.join();

        assert_eq!(exchanges.len(), 1);
        let ex = &exchanges[0];
        assert_eq!(ex.request.method, "GET");
        assert_eq!(ex.response.status, 200);
        assert_eq!(ex.response.content_encoding, ContentEncoding::Gzip);
        assert_eq!(
            ex.request.header_ci("authorization"),
            Some("Bearer <REDACTED:BEARER:1>")
        );
        // Verify JSON was decompressed AND scrubbed before storage.
        match &ex.response.body {
            WireBody::Json { value, .. } => {
                assert_eq!(value["ok"], true);
                let tok = value["access_token"].as_str().unwrap();
                assert!(tok.starts_with("<REDACTED:"));
            }
            other => panic!("expected decompressed JSON body, got {other:?}"),
        }
        let serialized = serde_json::to_string(&exchanges).unwrap();
        assert!(scan_for_unredacted_secrets(&serialized).is_empty());
        assert!(!serialized.contains("super_secret_token_value_123"));
        assert!(!serialized.contains("live_key_abc"));
    }
}
