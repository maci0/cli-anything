//! Web hydration extractor (`__NEXT_DATA__`, JSON-LD, and inline API routes).

use crate::extract_js_routes_regex_only;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::LazyLock;

static RE_NEXT_DATA: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?is)<script\b[^>]*\bid\s*=\s*["']__NEXT_DATA__["'][^>]*>(.*?)</script>"#).ok()
});
static RE_NEXT_MANIFEST: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"/_next/static/([A-Za-z0-9_-]{6,})/_(?:build|ssg)Manifest\.js"#).ok()
});
static RE_NEXT_RSC: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"__next_f\.push\(\[\s*\d+\s*,\s*"((?:[^"\\]|\\.)*)"\s*\]\)"#).ok());
static RE_JSON_LD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?is)<script\b[^>]*\btype\s*=\s*["']application/ld\+json["'][^>]*>(.*?)</script>"#)
        .ok()
});
static RE_NEXT_GRAPHQL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"["'`]((?:/_next/data|/graphql)[A-Za-z0-9_./{}$:-]*)["'`]"#).ok()
});

/// Structured metadata extracted from an HTML document's hydration payloads and inline scripts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationExtraction {
    pub next_build_id: Option<String>,
    pub json_ld_types: Vec<String>,
    pub api_routes: Vec<String>,
}

/// Extracts Next.js `__NEXT_DATA__` `buildId`, `<script type="application/ld+json">` `@type`s,
/// and inline API routes from raw HTML.
pub fn extract_web_hydration(html: &str) -> HydrationExtraction {
    let mut next_build_id = None;
    let mut json_ld_types = BTreeSet::new();
    let mut api_routes: BTreeSet<String> = extract_js_routes_regex_only(html).into_iter().collect();

    // 1. Extract __NEXT_DATA__ script payload
    if html.contains("__NEXT_DATA__")
        && let Some(re) = RE_NEXT_DATA.as_ref()
        && let Some(cap) = re.captures(html)
        && let Some(body) = cap.get(1)
    {
        let json_str = body.as_str().trim();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str)
            && let Some(bid) = val.get("buildId").and_then(serde_json::Value::as_str)
            && !bid.is_empty()
        {
            next_build_id = Some(bid.to_string());
        }
        for route in extract_js_routes_regex_only(json_str) {
            api_routes.insert(route);
        }
    }

    // 1b. Fallback buildId from Next.js static manifest path or inline buildId JSON property
    if next_build_id.is_none()
        && html.contains("/_next/static/")
        && let Some(re) = RE_NEXT_MANIFEST.as_ref()
        && let Some(cap) = re.captures(html)
        && let Some(bid) = cap.get(1)
    {
        next_build_id = Some(bid.as_str().to_string());
    }

    // 1c. Extract routes from Next.js App Router RSC streaming payloads (self.__next_f.push([1,"..."]))
    if html.contains("__next_f.push")
        && let Some(re) = RE_NEXT_RSC.as_ref()
    {
        for cap in re.captures_iter(html) {
            if let Some(m) = cap.get(1) {
                let raw = m.as_str();
                if raw.contains('\\') {
                    let unescaped = raw
                        .replace("\\\"", "\"")
                        .replace("\\\\", "\\")
                        .replace("\\/", "/");
                    for route in extract_js_routes_regex_only(&unescaped) {
                        api_routes.insert(route);
                    }
                } else {
                    for route in extract_js_routes_regex_only(raw) {
                        api_routes.insert(route);
                    }
                }
            }
        }
    }

    // 2. Extract JSON-LD <script type="application/ld+json"> @type declarations
    if html.contains("ld+json")
        && let Some(re) = RE_JSON_LD.as_ref()
    {
        for cap in re.captures_iter(html) {
            if let Some(body) = cap.get(1)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(body.as_str().trim())
            {
                collect_json_ld_types(&val, &mut json_ld_types);
            }
        }
    }

    // 3. Also capture `/_next/data/...` and `/graphql` routes in HTML/scripts
    if (html.contains("/_next/data") || html.contains("/graphql"))
        && let Some(re) = RE_NEXT_GRAPHQL.as_ref()
    {
        for cap in re.captures_iter(html) {
            if let Some(m) = cap.get(1) {
                api_routes.insert(m.as_str().to_string());
            }
        }
    }

    HydrationExtraction {
        next_build_id,
        json_ld_types: json_ld_types.into_iter().collect(),
        api_routes: api_routes.into_iter().collect(),
    }
}

fn collect_json_ld_types(val: &serde_json::Value, out: &mut BTreeSet<String>) {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(ty) = map.get("@type") {
                match ty {
                    serde_json::Value::String(s) if !s.is_empty() => {
                        out.insert(s.clone());
                    }
                    serde_json::Value::Array(arr) => {
                        for item in arr {
                            if let Some(s) = item.as_str()
                                && !s.is_empty()
                            {
                                out.insert(s.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(graph) = map.get("@graph") {
                collect_json_ld_types(graph, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_json_ld_types(item, out);
            }
        }
        _ => {}
    }
}
