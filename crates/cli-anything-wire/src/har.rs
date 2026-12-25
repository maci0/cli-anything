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
    let mut locator_buf = String::with_capacity(source_name.len() + 16);
    let mut material_buf = String::with_capacity(128);
    for (idx, mut entry) in root.log.entries.into_iter().enumerate() {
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
                .any(|origin| url_matches_origin(&entry.request.url, origin))
        {
            continue;
        }

        let mut req_headers = Vec::with_capacity(entry.request.headers.len());
        for h in entry.request.headers {
            if !h.name.starts_with(':') {
                req_headers.push(OrderedHeader::new(h.name, h.value));
            }
        }

        let mut res_headers = Vec::with_capacity(entry.response.headers.len());
        for h in entry.response.headers {
            if !h.name.starts_with(':') {
                res_headers.push(OrderedHeader::new(h.name, h.value));
            }
        }

        let req_protocol = parse_http_version(entry.request.http_version.as_deref());
        let res_protocol = parse_http_version(entry.response.http_version.as_deref());
        let req_encoding = detect_encoding(&req_headers);
        let res_encoding = detect_encoding(&res_headers);

        let req_body = parse_request_body(entry.request.post_data);
        let res_body = parse_response_body(entry.response.content);

        {
            use std::fmt::Write as _;
            locator_buf.clear();
            let _ = write!(locator_buf, "{source_name}#entry[{idx}]");
        }
        material_buf.clear();
        material_buf.push_str(&entry.request.method);
        material_buf.push(' ');
        material_buf.push_str(&entry.request.url);
        let evidence_id =
            EvidenceId::from_material("har_capture", &locator_buf, material_buf.as_bytes());

        entry.request.method.make_ascii_uppercase();

        exchanges.push(WireExchange {
            id: format!("ex_{:04}", exchanges.len() + 1),
            evidence_id: Some(evidence_id),
            captured_at: entry.started_date_time,
            request: WireRequest {
                method: entry.request.method,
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

#[inline]
fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

#[inline]
fn contains_ascii_ci(haystack: &str, needle_lower: &[u8]) -> bool {
    let h = haystack.as_bytes();
    let nlen = needle_lower.len();
    if nlen == 0 {
        return true;
    }
    if h.len() < nlen {
        return false;
    }
    let first_lo = needle_lower[0];
    let first_hi = first_lo.to_ascii_uppercase();
    let end = h.len() - nlen;
    let mut pos = 0;
    while pos <= end {
        let rel = if first_lo == first_hi {
            memchr::memchr(first_lo, &h[pos..=end])
        } else {
            memchr::memchr2(first_lo, first_hi, &h[pos..=end])
        };
        let Some(r) = rel else {
            return false;
        };
        let idx = pos + r;
        if h[idx..idx + nlen].eq_ignore_ascii_case(needle_lower) {
            return true;
        }
        pos = idx + 1;
    }
    false
}

#[inline]
fn url_matches_origin(url: &str, origin: &str) -> bool {
    let origin = origin.trim_end_matches('/');
    let Some(rest) = url.strip_prefix(origin) else {
        return false;
    };
    matches!(rest.as_bytes().first(), None | Some(b'/' | b'?' | b'#'))
}

fn is_static_asset(url: &str, resp: &HarResponse) -> bool {
    let no_query_or_frag = match memchr::memchr2(b'?', b'#', url.as_bytes()) {
        Some(cut) => &url[..cut],
        None => url,
    };
    let path_only = if let Some(scheme_sep) =
        memchr::memmem::find(no_query_or_frag.as_bytes(), b"://")
    {
        let after_scheme = &no_query_or_frag[scheme_sep + 3..];
        match memchr::memchr(b'/', after_scheme.as_bytes()) {
            Some(slash) => &after_scheme[slash..],
            None => "",
        }
    } else {
        no_query_or_frag
    };
    if let Some(dot) = memchr::memrchr(b'.', path_only.as_bytes()) {
        let ext = &path_only[dot..];
        let is_ext = match ext.len() {
            4 => {
                ext.eq_ignore_ascii_case(".css")
                    || ext.eq_ignore_ascii_case(".png")
                    || ext.eq_ignore_ascii_case(".jpg")
                    || ext.eq_ignore_ascii_case(".gif")
                    || ext.eq_ignore_ascii_case(".svg")
                    || ext.eq_ignore_ascii_case(".ico")
                    || ext.eq_ignore_ascii_case(".ttf")
                    || ext.eq_ignore_ascii_case(".eot")
                    || ext.eq_ignore_ascii_case(".map")
                    || ext.eq_ignore_ascii_case(".mp4")
            }
            5 => {
                ext.eq_ignore_ascii_case(".jpeg")
                    || ext.eq_ignore_ascii_case(".webp")
                    || ext.eq_ignore_ascii_case(".woff")
                    || ext.eq_ignore_ascii_case(".webm")
            }
            6 => ext.eq_ignore_ascii_case(".woff2"),
            _ => false,
        };
        if is_ext {
            return true;
        }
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

#[inline]
fn parse_http_version(raw: Option<&str>) -> TransportProtocol {
    let Some(s) = raw else {
        return TransportProtocol::Http11;
    };
    let bytes = s.as_bytes();
    if memchr::memchr(b'3', bytes).is_some() {
        TransportProtocol::Http3
    } else if memchr::memchr(b'2', bytes).is_some() {
        TransportProtocol::Http2
    } else {
        TransportProtocol::Http11
    }
}

#[inline]
fn has_encoding_token(val: &str, token: &str) -> bool {
    val.split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn detect_encoding(headers: &[OrderedHeader]) -> ContentEncoding {
    let Some(val) = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-encoding"))
        .map(|h| h.value.as_str())
    else {
        return ContentEncoding::Identity;
    };
    if has_encoding_token(val, "zstd") {
        ContentEncoding::Zstd
    } else if has_encoding_token(val, "br") {
        ContentEncoding::Brotli
    } else if has_encoding_token(val, "gzip") || has_encoding_token(val, "x-gzip") {
        ContentEncoding::Gzip
    } else if has_encoding_token(val, "deflate") {
        ContentEncoding::Deflate
    } else {
        ContentEncoding::Identity
    }
}

fn parse_request_body(post_data: Option<HarPostData>) -> WireBody {
    let Some(post) = post_data else {
        return WireBody::Empty;
    };
    let mime_ref = post.mime_type.as_deref().unwrap_or("");
    if contains_ascii_ci(mime_ref, b"application/x-www-form-urlencoded") {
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
    if contains_ascii_ci(mime_ref, b"json")
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
    {
        return WireBody::Json {
            value: val,
            raw: Some(text),
        };
    }
    let media_type = post.mime_type.and_then(|mut m| {
        if m.is_empty() {
            None
        } else {
            m.make_ascii_lowercase();
            Some(m)
        }
    });
    WireBody::Text { media_type, text }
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
    if (contains_ascii_ci(&mime, b"json")
        || stripped.starts_with('{')
        || stripped.starts_with('['))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_origins_enforces_origin_boundary() {
        assert!(url_matches_origin("https://api.example.com", "https://api.example.com"));
        assert!(url_matches_origin("https://api.example.com/v1", "https://api.example.com"));
        assert!(url_matches_origin("https://api.example.com?a=1", "https://api.example.com"));
        assert!(url_matches_origin("https://api.example.com#top", "https://api.example.com"));
        assert!(url_matches_origin("https://api.example.com/v1", "https://api.example.com/"));
        assert!(!url_matches_origin(
            "https://api.example.com.evil.com/v1",
            "https://api.example.com"
        ));
        assert!(!url_matches_origin(
            "https://api.example.com:8443/v1",
            "https://api.example.com"
        ));
    }

    #[test]
    fn is_static_asset_strips_fragment_and_ignores_host_tld() {
        let empty_resp = HarResponse {
            status: 200,
            http_version: None,
            headers: vec![],
            content: None,
        };
        assert!(is_static_asset("https://cdn.example.com/app.css#v1", &empty_resp));
        assert!(is_static_asset("https://cdn.example.com/app.css?x=1#v1", &empty_resp));
        assert!(!is_static_asset("https://example.map", &empty_resp));
        assert!(!is_static_asset("https://example.ico/", &empty_resp));
    }

    #[test]
    fn detect_encoding_matches_exact_comma_tokens() {
        assert_eq!(
            detect_encoding(&[OrderedHeader::new("Content-Encoding", "br")]),
            ContentEncoding::Brotli
        );
        assert_eq!(
            detect_encoding(&[OrderedHeader::new("Content-Encoding", "gzip, br")]),
            ContentEncoding::Brotli
        );
        assert_eq!(
            detect_encoding(&[OrderedHeader::new("Content-Encoding", "x-cbr")]),
            ContentEncoding::Identity
        );
    }
}
