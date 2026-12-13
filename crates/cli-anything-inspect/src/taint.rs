//! Dataflow taint analysis across sequential wire exchanges.
//!
//! Traces cookies, CSRF tokens, auth tokens, cursors, IDs, and hydration build IDs
//! produced by earlier responses that reappear in later requests.

use cli_anything_ir::{WireBody, WireExchange};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A directed dataflow edge linking a value emitted by an earlier response to its
/// reuse in a subsequent request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TaintEdge {
    pub source_exchange: String,
    pub source_location: String,
    pub sink_exchange: String,
    pub sink_location: String,
    pub token_kind: String,
}

#[derive(Debug, Clone)]
struct TaintSource {
    exchange_id: String,
    location: String,
    token_kind: String,
    value: String,
    cookie_name: Option<String>,
}

const TRACKED_JSON_KEYS: &[(&str, &str)] = &[
    ("access_token", "access_token"),
    ("accesstoken", "access_token"),
    ("refresh_token", "refresh_token"),
    ("id_token", "id_token"),
    ("token", "token"),
    ("csrf_token", "csrf_token"),
    ("csrftoken", "csrf_token"),
    ("xsrf_token", "csrf_token"),
    ("xsrftoken", "csrf_token"),
    ("id", "id"),
    ("next_cursor", "cursor"),
    ("nextcursor", "cursor"),
    ("endcursor", "cursor"),
    ("cursor", "cursor"),
    ("next_page_token", "cursor"),
    ("pagetoken", "cursor"),
    ("buildid", "build_id"),
    ("build_id", "build_id"),
    ("session_id", "session"),
    ("sessionid", "session"),
];

/// Analyzes an ordered sequence of [`WireExchange`]s and returns all discovered taint edges.
pub fn analyze_dataflow_taint(exchanges: &[WireExchange]) -> Vec<TaintEdge> {
    let mut sources: Vec<TaintSource> = Vec::new();
    let mut edges: BTreeSet<TaintEdge> = BTreeSet::new();

    for ex in exchanges {
        // 1. Check current request against all previously recorded taint sources.
        match_request_sinks(ex, &sources, &mut edges);

        // 2. Harvest new taint sources from current response for subsequent exchanges.
        harvest_response_sources(ex, &mut sources);
    }

    edges.into_iter().collect()
}

fn harvest_response_sources(ex: &WireExchange, sources: &mut Vec<TaintSource>) {
    // Set-Cookie and token-bearing response headers
    for h in &ex.response.headers {
        let lower_name = h.name.to_ascii_lowercase();
        if lower_name == "set-cookie" {
            if let Some((name, value)) = parse_set_cookie(&h.value)
                && is_trackable_value(&value)
            {
                let lower_cookie = name.to_ascii_lowercase();
                let kind = if lower_cookie.contains("xsrf") || lower_cookie.contains("csrf") {
                    "csrf_token"
                } else {
                    "cookie"
                };
                sources.push(TaintSource {
                    exchange_id: ex.id.clone(),
                    location: format!("response.header.set-cookie:{name}"),
                    token_kind: kind.to_string(),
                    value,
                    cookie_name: Some(name),
                });
            }
        } else if lower_name.contains("csrf") || lower_name.contains("xsrf") {
            let val = h.value.trim().to_string();
            if is_trackable_value(&val) {
                sources.push(TaintSource {
                    exchange_id: ex.id.clone(),
                    location: format!("response.header.{lower_name}"),
                    token_kind: "csrf_token".to_string(),
                    value: val,
                    cookie_name: None,
                });
            }
        }
    }

    // JSON response body fields
    if let WireBody::Json { value, .. } = &ex.response.body {
        harvest_json_value(value, "response.body", &ex.id, sources);
    }
}

fn harvest_json_value(
    val: &serde_json::Value,
    prefix: &str,
    exchange_id: &str,
    sources: &mut Vec<TaintSource>,
) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let loc = format!("{prefix}.{k}");
                let lower_k = k.to_ascii_lowercase();
                if let Some((_, kind)) = TRACKED_JSON_KEYS.iter().find(|(pat, _)| *pat == lower_k)
                    && let Some(str_val) = json_scalar_to_string(v)
                    && is_trackable_value(&str_val)
                {
                    sources.push(TaintSource {
                        exchange_id: exchange_id.to_string(),
                        location: loc.clone(),
                        token_kind: (*kind).to_string(),
                        value: str_val,
                        cookie_name: None,
                    });
                }
                harvest_json_value(v, &loc, exchange_id, sources);
            }
        }
        serde_json::Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let loc = format!("{prefix}[{idx}]");
                harvest_json_value(item, &loc, exchange_id, sources);
            }
        }
        _ => {}
    }
}

fn match_request_sinks(
    ex: &WireExchange,
    sources: &[TaintSource],
    edges: &mut BTreeSet<TaintEdge>,
) {
    // 1. Request headers (including Cookie and CSRF/Authorization headers)
    for h in &ex.request.headers {
        let lower_h = h.name.to_ascii_lowercase();
        if lower_h == "cookie" {
            let pairs = parse_cookie_header(&h.value);
            for src in sources {
                for (cname, cval) in &pairs {
                    let matched = if let Some(src_cname) = &src.cookie_name {
                        cname.eq_ignore_ascii_case(src_cname) && cval == &src.value
                    } else {
                        cval == &src.value
                    };
                    if matched {
                        edges.insert(TaintEdge {
                            source_exchange: src.exchange_id.clone(),
                            source_location: src.location.clone(),
                            sink_exchange: ex.id.clone(),
                            sink_location: format!("request.header.cookie:{cname}"),
                            token_kind: src.token_kind.clone(),
                        });
                    }
                }
            }
        } else {
            for src in sources {
                let matched = h.value == src.value
                    || h.value
                        .strip_prefix("Bearer ")
                        .or_else(|| h.value.strip_prefix("bearer "))
                        .is_some_and(|tok| tok.trim() == src.value)
                    || (h.value.contains(&src.value) && src.value.len() >= 6);
                if matched {
                    let kind = if lower_h.contains("csrf") || lower_h.contains("xsrf") {
                        "csrf_token".to_string()
                    } else {
                        src.token_kind.clone()
                    };
                    edges.insert(TaintEdge {
                        source_exchange: src.exchange_id.clone(),
                        source_location: src.location.clone(),
                        sink_exchange: ex.id.clone(),
                        sink_location: format!("request.header.{lower_h}"),
                        token_kind: kind,
                    });
                }
            }
        }
    }

    // 2. Request URL query parameters & path segments
    if let Ok(parsed_url) = url::Url::parse(&ex.request.url) {
        for (qk, qv) in parsed_url.query_pairs() {
            for src in sources {
                if qv == src.value {
                    edges.insert(TaintEdge {
                        source_exchange: src.exchange_id.clone(),
                        source_location: src.location.clone(),
                        sink_exchange: ex.id.clone(),
                        sink_location: format!("request.query.{qk}"),
                        token_kind: src.token_kind.clone(),
                    });
                }
            }
        }

        let path_segments: Vec<&str> = parsed_url
            .path()
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        for src in sources {
            if path_segments.iter().any(|seg| *seg == src.value) {
                edges.insert(TaintEdge {
                    source_exchange: src.exchange_id.clone(),
                    source_location: src.location.clone(),
                    sink_exchange: ex.id.clone(),
                    sink_location: "request.path".to_string(),
                    token_kind: src.token_kind.clone(),
                });
            }
        }
    }

    // 3. Request JSON body fields
    if let WireBody::Json { value, .. } = &ex.request.body {
        match_json_request_sinks(value, "request.body", &ex.id, sources, edges);
    }
}

fn match_json_request_sinks(
    val: &serde_json::Value,
    prefix: &str,
    exchange_id: &str,
    sources: &[TaintSource],
    edges: &mut BTreeSet<TaintEdge>,
) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let loc = format!("{prefix}.{k}");
                if let Some(s) = json_scalar_to_string(v) {
                    for src in sources {
                        if s == src.value {
                            edges.insert(TaintEdge {
                                source_exchange: src.exchange_id.clone(),
                                source_location: src.location.clone(),
                                sink_exchange: exchange_id.to_string(),
                                sink_location: loc.clone(),
                                token_kind: src.token_kind.clone(),
                            });
                        }
                    }
                }
                match_json_request_sinks(v, &loc, exchange_id, sources, edges);
            }
        }
        serde_json::Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let loc = format!("{prefix}[{idx}]");
                match_json_request_sinks(item, &loc, exchange_id, sources, edges);
            }
        }
        _ => {}
    }
}

fn parse_set_cookie(header_val: &str) -> Option<(String, String)> {
    let first = header_val.split(';').next()?.trim();
    let (name, value) = first.split_once('=')?;
    let name = name.trim();
    let value = value.trim();
    if name.is_empty() || value.is_empty() {
        return None;
    }
    Some((name.to_string(), value.to_string()))
}

fn parse_cookie_header(header_val: &str) -> Vec<(String, String)> {
    header_val
        .split(';')
        .filter_map(|part| {
            let (name, value) = part.trim().split_once('=')?;
            let name = name.trim();
            let value = value.trim();
            if name.is_empty() || value.is_empty() {
                None
            } else {
                Some((name.to_string(), value.to_string()))
            }
        })
        .collect()
}

fn json_scalar_to_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn is_trackable_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.len() < 3 {
        return false;
    }
    // Ignore redaction placeholders and trivial literals
    if trimmed.starts_with("<REDACTED") || trimmed.starts_with("REDACTED_") {
        return false;
    }
    !matches!(trimmed, "true" | "false" | "null" | "none" | "undefined")
}
