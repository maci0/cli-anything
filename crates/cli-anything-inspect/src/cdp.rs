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
static RE_NEXT_RSC: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"__next_f\.push\(\[\s*\d+\s*,\s*"((?:[^"\\]|\\.)*)"\s*\]\)"#).ok()
});
static RE_JSON_LD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)<script\b[^>]*\btype\s*=\s*["']application/ld\+json["'][^>]*>(.*?)</script>"#,
    )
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

/// Normalized SSR listing/search payload recovered from public HTML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsrPageExtraction {
    /// `next_data` or `json_ld`.
    pub kind: String,
    /// Query/filter keys observed on the page (URL query is added by the caller).
    pub query_keys: Vec<String>,
    /// CLI-friendly JSON envelope (`items` when a listing collection is present).
    pub payload: serde_json::Value,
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

/// Parses the Next.js `__NEXT_DATA__` JSON payload from an HTML document.
pub fn extract_next_data_value(html: &str) -> Option<serde_json::Value> {
    if !html.contains("__NEXT_DATA__") {
        return None;
    }
    let re = RE_NEXT_DATA.as_ref()?;
    let cap = re.captures(html)?;
    let body = cap.get(1)?.as_str().trim();
    serde_json::from_str(body).ok()
}

/// Recovers a structured SSR payload from public HTML (`__NEXT_DATA__` or listing JSON-LD).
///
/// Pages Router sites such as EdgeProp embed search results in `__NEXT_DATA__`. App Router
/// listing pages such as ERA expose schema.org `ItemList` / `CollectionPage` JSON-LD. Both
/// are public HTML; this never evaluates scripts or bypasses bot challenges.
pub fn extract_ssr_page_json(html: &str) -> Option<SsrPageExtraction> {
    if let Some(next) = extract_next_data_value(html) {
        let page_props = next
            .get("props")
            .and_then(|p| p.get("pageProps"))
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        if page_props.is_object() || page_props.is_array() {
            let mut query_keys = BTreeSet::new();
            collect_object_keys(next.get("query"), &mut query_keys);
            collect_object_keys(page_props.get("query"), &mut query_keys);
            collect_nonempty_object_keys(page_props.get("searchParams"), &mut query_keys);
            collect_object_keys(page_props.get("dataQuery"), &mut query_keys);
            let payload = normalize_ssr_payload(&next, &page_props);
            return Some(SsrPageExtraction {
                kind: "next_data".to_string(),
                query_keys: query_keys.into_iter().collect(),
                payload,
            });
        }
    }

    let json_ld_items = extract_listing_json_ld_items(html);
    if !json_ld_items.is_empty() {
        let mut query_keys = BTreeSet::new();
        for key in extract_rsc_filter_keys(html) {
            query_keys.insert(key);
        }
        return Some(SsrPageExtraction {
            kind: "json_ld".to_string(),
            query_keys: query_keys.into_iter().collect(),
            payload: serde_json::json!({
                "items": json_ld_items,
                "total": json_ld_items.len(),
            }),
        });
    }

    extract_html_document_payload(html)
}

/// Recovers structured fields, listing tables, definition lists, and comment blocks from SSR HTML.
pub fn extract_html_document_payload(html: &str) -> Option<SsrPageExtraction> {
    let fields = extract_html_kv_fields(html);
    let items = extract_html_table_items(html);
    let comments = extract_html_comments(html);
    if fields.is_empty() && items.is_empty() && comments.is_empty() {
        return None;
    }
    let mut payload = serde_json::Map::new();
    if !fields.is_empty() {
        payload.insert("fields".to_string(), serde_json::Value::Object(fields));
    }
    if !items.is_empty() {
        payload.insert("total".to_string(), serde_json::json!(items.len()));
        payload.insert("items".to_string(), serde_json::Value::Array(items));
    }
    if !comments.is_empty() {
        payload.insert("comments".to_string(), serde_json::Value::Array(comments));
    }
    Some(SsrPageExtraction {
        kind: "html_document".to_string(),
        query_keys: Vec::new(),
        payload: serde_json::Value::Object(payload),
    })
}

fn strip_tags(raw: &str) -> String {
    static TAG_RE: std::sync::LazyLock<Option<Regex>> =
        std::sync::LazyLock::new(|| Regex::new(r"(?is)<[^>]+>").ok());
    let text = TAG_RE
        .as_ref()
        .map(|re| re.replace_all(raw, " ").into_owned())
        .unwrap_or_else(|| raw.to_string());
    html_unescape_basic(&text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn html_unescape_basic(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ")
}

fn extract_html_kv_fields(html: &str) -> serde_json::Map<String, serde_json::Value> {
    let mut fields = serde_json::Map::new();
    static ROW_RE: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
        Regex::new(r"(?is)<tr\b[^>]*>\s*<th\b[^>]*>(.*?)</th>\s*<td\b[^>]*>(.*?)</td>").ok()
    });
    if let Some(re) = ROW_RE.as_ref() {
        for cap in re.captures_iter(html).take(64) {
            let key = strip_tags(cap.get(1).map(|m| m.as_str()).unwrap_or(""))
                .trim_end_matches(':')
                .trim()
                .to_string();
            let value = strip_tags(cap.get(2).map(|m| m.as_str()).unwrap_or(""));
            if key.is_empty() || value.is_empty() || key.len() > 80 {
                continue;
            }
            fields.insert(key, serde_json::Value::String(value));
        }
    }
    static DL_RE: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
        Regex::new(r"(?is)<dt\b[^>]*>(.*?)</dt>\s*<dd\b[^>]*>(.*?)</dd>").ok()
    });
    if let Some(re) = DL_RE.as_ref() {
        for cap in re.captures_iter(html).take(64) {
            let key = strip_tags(cap.get(1).map(|m| m.as_str()).unwrap_or(""))
                .trim_end_matches(':')
                .trim()
                .to_string();
            let value = strip_tags(cap.get(2).map(|m| m.as_str()).unwrap_or(""));
            if key.is_empty() || value.is_empty() {
                continue;
            }
            fields
                .entry(key)
                .or_insert(serde_json::Value::String(value));
        }
    }
    fields
}

fn extract_html_table_items(html: &str) -> Vec<serde_json::Value> {
    static TABLE_RE: std::sync::LazyLock<Option<Regex>> =
        std::sync::LazyLock::new(|| Regex::new(r"(?is)<table\b[^>]*>(.*?)</table>").ok());
    static ROW_RE: std::sync::LazyLock<Option<Regex>> =
        std::sync::LazyLock::new(|| Regex::new(r"(?is)<tr\b[^>]*>(.*?)</tr>").ok());
    static CELL_RE: std::sync::LazyLock<Option<Regex>> =
        std::sync::LazyLock::new(|| Regex::new(r"(?is)<t[hd]\b[^>]*>(.*?)</t[hd]>").ok());
    let Some(table_re) = TABLE_RE.as_ref() else {
        return Vec::new();
    };
    let Some(row_re) = ROW_RE.as_ref() else {
        return Vec::new();
    };
    let Some(cell_re) = CELL_RE.as_ref() else {
        return Vec::new();
    };
    let mut best = Vec::new();
    for table in table_re.captures_iter(html).take(8) {
        let body = table.get(1).map(|m| m.as_str()).unwrap_or("");
        let mut rows = row_re.captures_iter(body);
        let Some(header_row) = rows.next() else {
            continue;
        };
        let headers: Vec<String> = cell_re
            .captures_iter(header_row.get(1).map(|m| m.as_str()).unwrap_or(""))
            .map(|c| strip_tags(c.get(1).map(|m| m.as_str()).unwrap_or("")))
            .filter(|h| !h.is_empty())
            .collect();
        if headers.len() < 2 {
            continue;
        }
        let mut items = Vec::new();
        for row in rows.take(100) {
            let cells: Vec<String> = cell_re
                .captures_iter(row.get(1).map(|m| m.as_str()).unwrap_or(""))
                .map(|c| strip_tags(c.get(1).map(|m| m.as_str()).unwrap_or("")))
                .collect();
            if cells.iter().all(String::is_empty) {
                continue;
            }
            // Skip key/value detail tables already captured as `fields`.
            if cells.len() == 2
                && body.contains("<th")
                && !body.to_ascii_lowercase().contains("<thead")
            {
                items.clear();
                break;
            }
            let mut rec = serde_json::Map::new();
            for (idx, header) in headers.iter().enumerate() {
                if let Some(value) = cells.get(idx)
                    && !value.is_empty()
                {
                    rec.insert(header.clone(), serde_json::Value::String(value.clone()));
                }
            }
            if !rec.is_empty() {
                items.push(serde_json::Value::Object(rec));
            }
        }
        if items.len() > best.len() {
            best = items;
        }
    }
    best
}

fn extract_html_comments(html: &str) -> Vec<serde_json::Value> {
    static COMMENT_RE: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
        Regex::new(
            r#"(?is)<(?:h[1-6]|div|article|li)\b[^>]*(?:id|class)\s*=\s*["'][^"']*comment[^"']*["'][^>]*>(.*?)</(?:h[1-6]|div|article|li)>"#,
        )
        .ok()
    });
    let Some(re) = COMMENT_RE.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for cap in re.captures_iter(html).take(50) {
        let text = strip_tags(cap.get(1).map(|m| m.as_str()).unwrap_or(""));
        if text.len() < 3 {
            continue;
        }
        out.push(serde_json::json!({ "text": text }));
    }
    out
}

fn normalize_ssr_payload(
    next: &serde_json::Value,
    page_props: &serde_json::Value,
) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    if let Some(page) = next.get("page").cloned() {
        out.insert("page".to_string(), page);
    }
    if let Some(query) = next.get("query").cloned() {
        out.insert("query".to_string(), query);
    }
    if let Some(items) = listing_array_from_page_props(page_props) {
        let total = page_props
            .get("listingCounter")
            .cloned()
            .or_else(|| page_props.get("total").cloned())
            .unwrap_or_else(|| serde_json::json!(items.len()));
        out.insert("items".to_string(), serde_json::Value::Array(items));
        out.insert("total".to_string(), total);
    }
    out.insert("pageProps".to_string(), page_props.clone());
    serde_json::Value::Object(out)
}

fn listing_array_from_page_props(page_props: &serde_json::Value) -> Option<Vec<serde_json::Value>> {
    const KEYS: &[&str] = &[
        "listings",
        "items",
        "results",
        "properties",
        "records",
        "hits",
        "data",
    ];
    let obj = page_props.as_object()?;
    for key in KEYS {
        if let Some(arr) = obj.get(*key).and_then(serde_json::Value::as_array)
            && !arr.is_empty()
        {
            return Some(arr.clone());
        }
    }
    find_nested_listing_array(page_props, 0)
}

fn listing_array_is_usable(arr: &[serde_json::Value]) -> bool {
    arr.iter().any(looks_like_listing_record)
}

fn looks_like_listing_record(val: &serde_json::Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.contains_key("asking_price")
        || obj.contains_key("askingPrice")
        || obj.contains_key("listing_id")
        || obj.contains_key("listingId")
        || obj.contains_key("asset_id")
        || obj.contains_key("project_name")
        || (obj.contains_key("title")
            && (obj.contains_key("url") || obj.contains_key("id") || obj.contains_key("href")))
}

fn find_nested_listing_array(
    val: &serde_json::Value,
    depth: usize,
) -> Option<Vec<serde_json::Value>> {
    if depth > 3 {
        return None;
    }
    match val {
        serde_json::Value::Array(arr) if listing_array_is_usable(arr) => Some(arr.clone()),
        serde_json::Value::Object(map) => {
            let mut best: Option<Vec<serde_json::Value>> = None;
            for (key, child) in map {
                if matches!(
                    key.as_str(),
                    "breadcrumbs" | "staticUrlData" | "static_seo" | "devSummary" | "pageData"
                ) {
                    continue;
                }
                if let Some(found) = find_nested_listing_array(child, depth + 1)
                    && best.as_ref().is_none_or(|cur| found.len() > cur.len())
                {
                    best = Some(found);
                }
            }
            best
        }
        serde_json::Value::Array(arr) => {
            let mut best: Option<Vec<serde_json::Value>> = None;
            for child in arr.iter().take(8) {
                if let Some(found) = find_nested_listing_array(child, depth + 1)
                    && best.as_ref().is_none_or(|cur| found.len() > cur.len())
                {
                    best = Some(found);
                }
            }
            best
        }
        _ => None,
    }
}

fn collect_object_keys(val: Option<&serde_json::Value>, out: &mut BTreeSet<String>) {
    let Some(obj) = val.and_then(serde_json::Value::as_object) else {
        return;
    };
    for key in obj.keys() {
        if is_safe_query_key(key) {
            out.insert(key.clone());
        }
    }
}

fn collect_nonempty_object_keys(val: Option<&serde_json::Value>, out: &mut BTreeSet<String>) {
    let Some(obj) = val.and_then(serde_json::Value::as_object) else {
        return;
    };
    for (key, value) in obj {
        if !is_safe_query_key(key) || json_value_is_empty(value) {
            continue;
        }
        out.insert(key.clone());
    }
}

fn json_value_is_empty(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => true,
        serde_json::Value::String(s) => s.is_empty(),
        serde_json::Value::Array(a) => a.is_empty(),
        serde_json::Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

fn is_safe_query_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn extract_listing_json_ld_items(html: &str) -> Vec<serde_json::Value> {
    let Some(re) = RE_JSON_LD.as_ref() else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for cap in re.captures_iter(html) {
        let Some(body) = cap.get(1) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(body.as_str().trim()) else {
            continue;
        };
        collect_listing_json_ld_items(&val, &mut items);
        if items.len() >= 50 {
            items.truncate(50);
            break;
        }
    }
    items
}

fn collect_listing_json_ld_items(val: &serde_json::Value, out: &mut Vec<serde_json::Value>) {
    match val {
        serde_json::Value::Object(map) => {
            let ty = json_ld_type_name(map.get("@type"));
            if matches!(
                ty.as_deref(),
                Some("ItemList" | "CollectionPage" | "RealEstateListing" | "SearchResultsPage")
            ) && let Some(list) = map.get("itemListElement").or_else(|| map.get("mainEntity"))
            {
                collect_item_list_entries(list, out);
            }
            if let Some(graph) = map.get("@graph") {
                collect_listing_json_ld_items(graph, out);
            }
            if let Some(main) = map.get("mainEntity") {
                collect_listing_json_ld_items(main, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_listing_json_ld_items(item, out);
            }
        }
        _ => {}
    }
}

fn collect_item_list_entries(val: &serde_json::Value, out: &mut Vec<serde_json::Value>) {
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_item_list_entries(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(list) = map.get("itemListElement") {
                collect_item_list_entries(list, out);
                return;
            }
            let url = map
                .get("url")
                .and_then(serde_json::Value::as_str)
                .or_else(|| {
                    map.get("item").and_then(|item| {
                        item.as_str()
                            .or_else(|| item.get("url").and_then(serde_json::Value::as_str))
                    })
                })
                .unwrap_or("");
            if !looks_like_listing_url(url) {
                return;
            }
            let mut rec = serde_json::Map::new();
            if let Some(name) = map.get("name").cloned() {
                rec.insert("name".to_string(), name);
            }
            rec.insert(
                "url".to_string(),
                serde_json::Value::String(url.to_string()),
            );
            if let Some(pos) = map.get("position").cloned() {
                rec.insert("position".to_string(), pos);
            }
            if let Some(price) = map.get("price").cloned() {
                rec.insert("price".to_string(), price);
            }
            out.push(serde_json::Value::Object(rec));
        }
        _ => {}
    }
}

fn looks_like_listing_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("/listing/")
        || lower.contains("/property/")
        || lower.contains("/rent")
        || lower.contains("/sale")
}

fn json_ld_type_name(val: Option<&serde_json::Value>) -> Option<String> {
    match val? {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Array(arr) => arr.iter().find_map(|v| v.as_str().map(str::to_string)),
        _ => None,
    }
}

fn extract_rsc_filter_keys(html: &str) -> Vec<String> {
    let mut keys = BTreeSet::new();
    collect_filters_object_keys(html, &mut keys);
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
                    collect_filters_object_keys(&unescaped, &mut keys);
                } else {
                    collect_filters_object_keys(raw, &mut keys);
                }
            }
        }
    }
    keys.into_iter().take(32).collect()
}

fn collect_filters_object_keys(source: &str, out: &mut BTreeSet<String>) {
    let Some(idx) = source.find("\"filters\":") else {
        return;
    };
    let rest = source.get(idx + 10..).unwrap_or("");
    let trimmed = rest.trim_start();
    if !trimmed.starts_with('{') {
        return;
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        .or_else(|_| parse_json_object_prefix(trimmed))
    {
        collect_object_keys(Some(&val), out);
    }
}

fn parse_json_object_prefix(source: &str) -> Result<serde_json::Value, serde_json::Error> {
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escape = false;
    for (idx, ch) in source.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return serde_json::from_str(&source[..=idx]);
                }
            }
            _ => {}
        }
    }
    serde_json::from_str(source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_data_and_json_ld_extractors_are_deterministic() {
        let html = r#"<html><script id="__NEXT_DATA__" type="application/json">{"page":"/x","query":{"q":"a"},"props":{"pageProps":{"listings":[{"id":1,"title":"A"}]}}}</script></html>"#;
        let a = extract_ssr_page_json(html).unwrap();
        let b = extract_ssr_page_json(html).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.payload["items"][0]["title"], "A");
    }

    #[test]
    fn nested_popular_properties_are_recovered_as_listing_items() {
        let html = r#"<html><script id="__NEXT_DATA__" type="application/json">{"page":"/property-search-project","query":{"keyword":"sea view","type":"hdb"},"props":{"pageProps":{"popularProperties":{"r":[{"asset_id":1,"project_name":"Town","street_name":"A","alias":"town-1","total":2}]},"breadcrumbs":[{"title":"Home","href":"/"}]}}}</script></html>"#;
        let extracted = extract_ssr_page_json(html).unwrap();
        assert_eq!(extracted.payload["items"][0]["project_name"], "Town");
        assert_eq!(extracted.payload["total"], 1);
    }

    #[test]
    fn html_tables_definition_lists_and_comments_are_recovered() {
        let html = r#"
            <table id="pkginfo"><tr><th>Description:</th><td>Example package</td></tr></table>
            <table class="results"><thead><tr><th>Name</th><th>Version</th></tr></thead>
            <tr><td>demo</td><td>1.0</td></tr></table>
            <h4 id="comment-1" class="comment-header">alice commented</h4>
        "#;
        let extracted = extract_ssr_page_json(html).unwrap();
        assert_eq!(extracted.kind, "html_document");
        assert_eq!(
            extracted.payload["fields"]["Description"],
            "Example package"
        );
        assert_eq!(extracted.payload["items"][0]["Name"], "demo");
        assert!(
            extracted.payload["comments"][0]["text"]
                .as_str()
                .unwrap()
                .contains("alice")
        );
    }
}
