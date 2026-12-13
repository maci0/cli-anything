//! Web hydration extractor (`__NEXT_DATA__`, JSON-LD, and inline API routes).

use crate::extract_js_routes;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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
    let mut api_routes: BTreeSet<String> = extract_js_routes(html).into_iter().collect();

    // 1. Extract __NEXT_DATA__ script payload
    if let Ok(re) = Regex::new(
        r#"(?is)<script\b[^>]*\bid\s*=\s*["']__NEXT_DATA__["'][^>]*>(.*?)</script>"#,
    ) && let Some(cap) = re.captures(html)
        && let Some(body) = cap.get(1)
    {
        let json_str = body.as_str().trim();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str)
            && let Some(bid) = val.get("buildId").and_then(serde_json::Value::as_str)
            && !bid.is_empty()
        {
            next_build_id = Some(bid.to_string());
        }
        for route in extract_js_routes(json_str) {
            api_routes.insert(route);
        }
    }

    // 1b. Fallback buildId from Next.js static manifest path or inline buildId JSON property
    if next_build_id.is_none()
        && let Ok(re) = Regex::new(
            r#"/_next/static/([A-Za-z0-9_-]{6,})/_(?:build|ssg)Manifest\.js"#,
        )
        && let Some(cap) = re.captures(html)
        && let Some(bid) = cap.get(1)
    {
        next_build_id = Some(bid.as_str().to_string());
    }

    // 1c. Extract routes from Next.js App Router RSC streaming payloads (self.__next_f.push([1,"..."]))
    if let Ok(re) = Regex::new(r#"__next_f\.push\(\[\s*\d+\s*,\s*"((?:[^"\\]|\\.)*)"\s*\]\)"#) {
        for cap in re.captures_iter(html) {
            if let Some(m) = cap.get(1) {
                let unescaped = m
                    .as_str()
                    .replace("\\\"", "\"")
                    .replace("\\\\", "\\")
                    .replace("\\/", "/");
                for route in extract_js_routes(&unescaped) {
                    api_routes.insert(route);
                }
            }
        }
    }

    // 2. Extract JSON-LD <script type="application/ld+json"> @type declarations
    if let Ok(re) = Regex::new(
        r#"(?is)<script\b[^>]*\btype\s*=\s*["']application/ld\+json["'][^>]*>(.*?)</script>"#,
    ) {
        for cap in re.captures_iter(html) {
            if let Some(body) = cap.get(1)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(body.as_str().trim())
            {
                collect_json_ld_types(&val, &mut json_ld_types);
            }
        }
    }

    // 3. Also capture `/_next/data/...` and `/graphql` routes in HTML/scripts
    if let Ok(re) = Regex::new(r#"["'`]((?:/_next/data|/graphql)[A-Za-z0-9_./{}$:-]*)["'`]"#) {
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
