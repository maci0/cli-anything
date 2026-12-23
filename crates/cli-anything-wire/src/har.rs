use cli_anything_evidence::{ErrorKind, EvidenceId, ToolError};
use cli_anything_ir::{
    ContentEncoding, OrderedHeader, TransportProtocol, WireBody, WireExchange, WireRequest,
    WireResponse,
};
use serde::Deserialize;

/// Options controlling HAR 1.2 ingestion.
#[derive(Debug, Clone)]
pub struct HarImportOptions {
    /// Drop static assets (CSS, images, fonts, source maps) during import.
    pub filter_static_assets: bool,
    /// Optional origin prefix allowlist (empty = allow all API origins).
    pub allow_origins: Vec<String>,
}

impl Default for HarImportOptions {
    fn default() -> Self {
        Self {
            filter_static_assets: true,
            allow_origins: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct HarRoot {
    log: HarLog,
}

#[derive(Debug, Deserialize)]
struct HarLog {
    entries: Vec<HarEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarEntry {
    started_date_time: Option<String>,
    request: HarRequest,
    response: HarResponse,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarRequest {
    method: String,
    url: String,
    http_version: Option<String>,
    #[serde(default)]
    headers: Vec<HarNameValue>,
    post_data: Option<HarPostData>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarResponse {
    #[serde(default)]
    status: i64,
    http_version: Option<String>,
    #[serde(default)]
    headers: Vec<HarNameValue>,
    content: Option<HarContent>,
}

#[derive(Debug, Deserialize)]
struct HarNameValue {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarPostData {
    mime_type: Option<String>,
    text: Option<String>,
    #[serde(default)]
    params: Vec<HarPostParam>,
}

#[derive(Debug, Deserialize)]
struct HarPostParam {
    name: String,
    value: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarContent {
    mime_type: Option<String>,
    text: Option<String>,
    encoding: Option<String>,
}

/// Parses a HAR 1.2 JSON string into canonical [`WireExchange`] entries preserving
/// exact header ordering, casing, HTTP version, and body structure.
pub fn parse_har_1_2(
    source_name: &str,
    har_json: &str,
    opts: &HarImportOptions,
) -> Result<Vec<WireExchange>, ToolError> {
    let root: HarRoot = serde_json::from_str(har_json).map_err(|e| {
        ToolError::new(ErrorKind::Usage, format!("invalid HAR 1.2 JSON: {e}"))
            .with_hint("Export a standard HAR 1.2 capture from browser DevTools or local proxy")
    })?;

    let mut exchanges = Vec::with_capacity(root.log.entries.len());
    for (idx, entry) in root.log.entries.into_iter().enumerate() {
        let Ok(status) = u16::try_from(entry.response.status) else {
            continue;
        };
        if status == 0 {
            continue;
        }
        if opts.filter_static_assets && is_static_asset(&entry.request.url, &entry.response) {
            continue;
        }
        if !opts.allow_origins.is_empty()
            && !opts
                .allow_origins
                .iter()
                .any(|origin| entry.request.url.starts_with(origin))
        {
            continue;
        }

        let req_headers: Vec<OrderedHeader> = entry
            .request
            .headers
            .into_iter()
            .filter(|h| !h.name.starts_with(':'))
            .map(|h| OrderedHeader::new(h.name, h.value))
            .collect();

        let res_headers: Vec<OrderedHeader> = entry
            .response
            .headers
            .into_iter()
            .filter(|h| !h.name.starts_with(':'))
            .map(|h| OrderedHeader::new(h.name, h.value))
            .collect();

        let req_protocol = parse_http_version(entry.request.http_version.as_deref());
        let res_protocol = parse_http_version(entry.response.http_version.as_deref());
        let req_encoding = detect_encoding(&req_headers);
        let res_encoding = detect_encoding(&res_headers);

        let req_body = parse_request_body(entry.request.post_data);
        let res_body = parse_response_body(entry.response.content);

        let locator = format!("{source_name}#entry[{idx}]");
        let evidence_id = EvidenceId::from_material(
            "har_capture",
            &locator,
            format!("{} {}", entry.request.method, entry.request.url).as_bytes(),
        );

        exchanges.push(WireExchange {
            id: format!("ex_{:04}", exchanges.len() + 1),
            evidence_id: Some(evidence_id),
            captured_at: entry.started_date_time,
            request: WireRequest {
                method: entry.request.method.to_ascii_uppercase(),
                url: entry.request.url,
                protocol: req_protocol,
                headers: req_headers,
                content_encoding: req_encoding,
                body: req_body,
            },
            response: WireResponse {
                status,
                protocol: res_protocol,
                headers: res_headers,
                content_encoding: res_encoding,
                body: res_body,
                stream_frames: Vec::new(),
            },
            redactions: Vec::new(),
            volatile_pointers: Vec::new(),
        });
    }

    Ok(exchanges)
}

fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn is_static_asset(url: &str, resp: &HarResponse) -> bool {
    let path_only = url.split('?').next().unwrap_or(url);
    const EXTENSIONS: &[&str] = &[
        ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff", ".woff2",
        ".ttf", ".eot", ".map", ".mp4", ".webm",
    ];
    if EXTENSIONS
        .iter()
        .any(|ext| ends_with_ascii_ci(path_only, ext))
    {
        return true;
    }
    if let Some(content) = &resp.content
        && let Some(mime) = &content.mime_type
        && (starts_with_ascii_ci(mime, "text/css")
            || starts_with_ascii_ci(mime, "image/")
            || starts_with_ascii_ci(mime, "font/")
            || starts_with_ascii_ci(mime, "audio/")
            || starts_with_ascii_ci(mime, "video/"))
    {
        return true;
    }
    false
}

fn parse_http_version(raw: Option<&str>) -> TransportProtocol {
    let lower = raw.unwrap_or("HTTP/1.1").to_ascii_lowercase();
    if lower.contains("3") || lower == "h3" {
        TransportProtocol::Http3
    } else if lower.contains("2") || lower == "h2" {
        TransportProtocol::Http2
    } else {
        TransportProtocol::Http11
    }
}

fn detect_encoding(headers: &[OrderedHeader]) -> ContentEncoding {
    let val = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-encoding"))
        .map(|h| h.value.to_ascii_lowercase());
    match val.as_deref() {
        Some(v) if v.contains("zstd") => ContentEncoding::Zstd,
        Some(v) if v.contains("br") => ContentEncoding::Brotli,
        Some(v) if v.contains("gzip") => ContentEncoding::Gzip,
        Some(v) if v.contains("deflate") => ContentEncoding::Deflate,
        _ => ContentEncoding::Identity,
    }
}

fn parse_request_body(post_data: Option<HarPostData>) -> WireBody {
    let Some(post) = post_data else {
        return WireBody::Empty;
    };
    let mime = post.mime_type.unwrap_or_default().to_ascii_lowercase();
    if mime.contains("application/x-www-form-urlencoded") {
        let fields = if !post.params.is_empty() {
            post.params
                .into_iter()
                .map(|p| (p.name, p.value.unwrap_or_default()))
                .collect()
        } else {
            post.text
                .as_deref()
                .map(|t| {
                    url::form_urlencoded::parse(t.as_bytes())
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect()
                })
                .unwrap_or_default()
        };
        return WireBody::FormUrlEncoded {
            fields,
            raw: post.text,
        };
    }

    let Some(text) = post.text else {
        return WireBody::Empty;
    };
    if text.is_empty() {
        return WireBody::Empty;
    }
    if mime.contains("json")
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
    {
        return WireBody::Json {
            value: val,
            raw: Some(text),
        };
    }
    WireBody::Text {
        media_type: if mime.is_empty() { None } else { Some(mime) },
        text,
    }
}

fn parse_response_body(content: Option<HarContent>) -> WireBody {
    let Some(content) = content else {
        return WireBody::Empty;
    };
    let mime = content.mime_type.unwrap_or_default();
    let Some(text) = content.text else {
        return WireBody::Empty;
    };
    if text.is_empty() {
        return WireBody::Empty;
    }
    if content.encoding.as_deref() == Some("base64") {
        return WireBody::Binary {
            media_type: if mime.is_empty() {
                "application/octet-stream".to_string()
            } else {
                mime
            },
            raw_b64: text,
        };
    }
    // Strip common XSSI prefixes such as ")]}'\n" cleanly when parsing JSON.
    let stripped = strip_xssi_prefix(&text);
    if (mime.to_ascii_lowercase().contains("json") || stripped.starts_with('{') || stripped.starts_with('['))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(stripped)
    {
        return WireBody::Json {
            value: val,
            raw: Some(text),
        };
    }
    WireBody::Text {
        media_type: if mime.is_empty() { None } else { Some(mime) },
        text,
    }
}

fn strip_xssi_prefix(text: &str) -> &str {
    for prefix in [")]}'\n", ")]}',\n", ")]}'\r\n"] {
        if let Some(rest) = text.strip_prefix(prefix) {
            return rest.trim_start();
        }
    }
    text.trim_start()
}
