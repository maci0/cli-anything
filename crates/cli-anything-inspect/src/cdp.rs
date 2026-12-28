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

/// Recovers a structured SSR payload from public HTML (`__NEXT_DATA__`, JSON-LD, RSC, OG).
///
/// Pages Router sites embed search results in `__NEXT_DATA__`. App Router listing pages
/// expose schema.org JSON-LD and RSC listing cards. Detail pages expose `RealEstateListing`
/// JSON-LD, OpenGraph tags, and gallery URLs. This never evaluates scripts or bypasses
/// bot challenges.
pub fn extract_ssr_page_json(html: &str) -> Option<SsrPageExtraction> {
    let mut query_keys = BTreeSet::new();
    for key in extract_html_form_query_keys(html) {
        query_keys.insert(key);
    }
    for key in extract_rsc_filter_keys(html) {
        query_keys.insert(key);
    }

    if let Some(next) = extract_next_data_value(html) {
        let page_props = next
            .get("props")
            .and_then(|p| p.get("pageProps"))
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        if page_props.is_object() || page_props.is_array() {
            collect_object_keys(next.get("query"), &mut query_keys);
            collect_object_keys(page_props.get("query"), &mut query_keys);
            collect_object_keys(page_props.get("searchParams"), &mut query_keys);
            collect_object_keys(page_props.get("dataQuery"), &mut query_keys);
            let payload = normalize_ssr_payload(&next, &page_props, html);
            return Some(SsrPageExtraction {
                kind: "next_data".to_string(),
                query_keys: query_keys.into_iter().collect(),
                payload,
            });
        }
    }

    let mut items = extract_listing_json_ld_items(html);
    merge_listing_items(&mut items, extract_rsc_listing_cards(html));
    merge_listing_items(&mut items, extract_html_listing_cards(html));
    items = prefer_json_ld_detail(html, items);
    if items.is_empty()
        && let Some(detail) = extract_detail_listing(html)
    {
        items.push(detail);
    }
    if !items.is_empty() {
        let items: Vec<serde_json::Value> =
            items.into_iter().map(normalize_listing_record).collect();
        let kind = if items.len() == 1
            && extract_listing_json_ld_items(html).len() <= 1
            && extract_rsc_listing_cards(html).is_empty()
        {
            "detail"
        } else if html.contains("__next_f.push") {
            "rsc"
        } else {
            "json_ld"
        };
        let mut payload = serde_json::Map::new();
        if items.len() == 1 && kind == "detail" {
            payload.insert("item".to_string(), items[0].clone());
        }
        payload.insert("total".to_string(), serde_json::json!(items.len()));
        payload.insert("items".to_string(), serde_json::Value::Array(items));
        return Some(SsrPageExtraction {
            kind: kind.to_string(),
            query_keys: query_keys.into_iter().collect(),
            payload: serde_json::Value::Object(payload),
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

/// Normalizes a JSON API or SSR payload into a listing envelope with media URLs.
pub fn normalize_listing_json(value: serde_json::Value) -> serde_json::Value {
    if let Some(items) = listing_array_from_json(&value) {
        let items: Vec<serde_json::Value> =
            items.into_iter().map(normalize_listing_record).collect();
        let mut out = match value {
            serde_json::Value::Object(map) => map,
            other => {
                let mut map = serde_json::Map::new();
                map.insert("data".to_string(), other);
                map
            }
        };
        let total = out
            .get("total")
            .cloned()
            .or_else(|| out.get("listingCounter").cloned())
            .unwrap_or_else(|| serde_json::json!(items.len()));
        out.insert("items".to_string(), serde_json::Value::Array(items));
        out.insert("total".to_string(), total);
        return serde_json::Value::Object(out);
    }
    if value.as_object().is_some_and(looks_like_listing_object) {
        let item = normalize_listing_record(value);
        return serde_json::json!({
            "item": item,
            "items": [item],
            "total": 1
        });
    }
    value
}

/// Parses a public JSON API body into a listing envelope when the payload is JSON.
pub fn extract_json_api_payload(body: &str) -> Option<SsrPageExtraction> {
    let trimmed = body.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return None;
    }
    let value = serde_json::from_str::<serde_json::Value>(trimmed).ok()?;
    let payload = normalize_listing_json(value);
    Some(SsrPageExtraction {
        kind: "json_api".to_string(),
        query_keys: Vec::new(),
        payload,
    })
}

/// Infers a GET detail path template from observed listing URLs.
pub fn infer_listing_detail_template(urls: &[String]) -> Option<String> {
    let mut paths: Vec<Vec<String>> = urls
        .iter()
        .filter_map(|raw| listing_url_path(raw))
        .filter(|segs| !segs.is_empty())
        .collect();
    if paths.is_empty() {
        return None;
    }
    paths.sort();
    paths.dedup();
    let len = paths[0].len();
    let prefix = common_prefix_len(&paths);
    let same_len = paths.iter().all(|p| p.len() == len);
    let varying = if same_len {
        (0..len)
            .filter(|idx| paths.iter().any(|p| p[*idx] != paths[0][*idx]))
            .count()
    } else {
        2
    };
    if !same_len || varying > 1 {
        let mut segs = if prefix == 0 {
            Vec::new()
        } else {
            paths[0][..prefix].to_vec()
        };
        segs.push("{listing_path}".to_string());
        return Some(format!("/{}", segs.join("/")));
    }
    let mut template = Vec::new();
    for idx in 0..len {
        let first = &paths[0][idx];
        if paths.iter().all(|p| p[idx] == *first) {
            template.push(first.clone());
        } else {
            template.push("{id}".to_string());
        }
    }
    if template.iter().any(|s| s.starts_with('{')) {
        Some(format!("/{}", template.join("/")))
    } else if len >= 1 {
        let mut segs = template;
        if let Some(last) = segs.last_mut() {
            *last = "{id}".to_string();
        }
        Some(format!("/{}", segs.join("/")))
    } else {
        None
    }
}

/// Collects listing detail URLs from a normalized payload.
pub fn listing_urls_from_payload(payload: &serde_json::Value) -> Vec<String> {
    let mut urls = BTreeSet::new();
    let items = payload
        .get("items")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    for item in items {
        if let Some(url) = listing_record_url(&item)
            && looks_like_listing_url(&url)
        {
            urls.insert(url);
        }
    }
    if let Some(url) = payload.get("item").and_then(listing_record_url)
        && looks_like_listing_url(&url)
    {
        urls.insert(url);
    }
    urls.into_iter().collect()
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
    html: &str,
) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    if let Some(page) = next.get("page").cloned() {
        out.insert("page".to_string(), page);
    }
    if let Some(query) = next.get("query").cloned() {
        out.insert("query".to_string(), query);
    }
    let mut items = listing_array_from_page_props(page_props).unwrap_or_default();
    merge_listing_items(&mut items, extract_listing_json_ld_items(html));
    merge_listing_items(&mut items, extract_rsc_listing_cards(html));
    merge_listing_items(&mut items, extract_html_listing_cards(html));
    items = prefer_json_ld_detail(html, items);
    if items.is_empty()
        && let Some(detail) = extract_detail_listing(html)
    {
        items.push(detail);
    }
    if !items.is_empty() {
        let items: Vec<serde_json::Value> =
            items.into_iter().map(normalize_listing_record).collect();
        let total = page_props
            .get("listingCounter")
            .cloned()
            .or_else(|| page_props.get("total").cloned())
            .unwrap_or_else(|| serde_json::json!(items.len()));
        if items.len() == 1 {
            out.insert("item".to_string(), items[0].clone());
        }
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
            && listing_array_is_usable(arr)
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
    looks_like_listing_object(obj)
}

fn looks_like_listing_object(obj: &serde_json::Map<String, serde_json::Value>) -> bool {
    obj.contains_key("asking_price")
        || obj.contains_key("askingPrice")
        || obj.contains_key("listing_id")
        || obj.contains_key("listingId")
        || obj.contains_key("listing_url")
        || obj.contains_key("asset_id")
        || obj.contains_key("project_name")
        || obj.contains_key("photo_url")
        || obj.contains_key("photos")
        || ((obj.contains_key("title") || obj.contains_key("name"))
            && (obj.contains_key("id")
                || listing_record_url_from_map(obj).is_some_and(|u| looks_like_listing_url(&u))))
        || (obj.contains_key("name")
            && (obj.contains_key("image")
                || obj.contains_key("offers")
                || obj.contains_key("price")))
}

fn find_nested_listing_array(
    val: &serde_json::Value,
    depth: usize,
) -> Option<Vec<serde_json::Value>> {
    if depth > 6 {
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
            if let Some(image) = map.get("image").cloned() {
                rec.insert("image".to_string(), image);
            }
            if let Some(desc) = map.get("description").cloned() {
                rec.insert("description".to_string(), desc);
            }
            if let Some(item) = map.get("item").cloned()
                && item.is_object()
            {
                rec.insert("item".to_string(), item);
            }
            out.push(normalize_listing_record(serde_json::Value::Object(rec)));
        }
        _ => {}
    }
}

fn looks_like_listing_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("/listing/")
        || lower.starts_with("listing/")
        || lower.contains("/property/")
        || lower.starts_with("property/")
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

fn listing_array_from_json(value: &serde_json::Value) -> Option<Vec<serde_json::Value>> {
    if let Some(arr) = value.as_array()
        && listing_array_is_usable(arr)
    {
        return Some(arr.clone());
    }
    listing_array_from_page_props(value).or_else(|| find_nested_listing_array(value, 0))
}

fn merge_listing_items(dst: &mut Vec<serde_json::Value>, extra: Vec<serde_json::Value>) {
    for item in extra {
        let key = listing_record_url(&item).or_else(|| {
            item.get("id")
                .or_else(|| item.get("listing_id"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        });
        if let Some(key) = key
            && let Some(existing) = dst.iter_mut().find(|cur| {
                listing_urls_match(listing_record_url(cur).as_deref(), Some(key.as_str()))
                    || cur.get("id").and_then(serde_json::Value::as_str) == Some(key.as_str())
                    || cur.get("listing_id").and_then(serde_json::Value::as_str)
                        == Some(key.as_str())
            })
        {
            merge_listing_record(existing, &item);
            continue;
        }
        dst.push(item);
    }
}

fn merge_listing_record(dst: &mut serde_json::Value, src: &serde_json::Value) {
    let (Some(dst_map), Some(src_map)) = (dst.as_object_mut(), src.as_object()) else {
        return;
    };
    for (k, v) in src_map {
        dst_map.entry(k.clone()).or_insert_with(|| v.clone());
    }
}

fn normalize_listing_record(mut item: serde_json::Value) -> serde_json::Value {
    let Some(map) = item.as_object_mut() else {
        return item;
    };
    if !map.contains_key("url")
        && let Some(url) = map.get("href").or_else(|| map.get("listing_url")).cloned()
    {
        map.insert("url".to_string(), url);
    }
    if let Some(attrs) = map
        .get("attributes")
        .and_then(serde_json::Value::as_object)
        .cloned()
    {
        for key in [
            "price",
            "bedrooms",
            "bathrooms",
            "area_size",
            "area_size_formatted",
            "tenure",
        ] {
            if !map.contains_key(key)
                && let Some(v) = attrs.get(key).cloned()
            {
                map.insert(key.to_string(), v);
            }
        }
        if !map.contains_key("area")
            && let Some(v) = attrs
                .get("area_size_formatted")
                .or_else(|| attrs.get("area_size"))
                .cloned()
        {
            map.insert("area".to_string(), v);
        }
    }
    if let Some(offers) = map.get("offers").cloned() {
        if !map.contains_key("price")
            && let Some(price) = offers.get("price").cloned()
        {
            map.insert("price".to_string(), price);
        }
        if !map.contains_key("availability")
            && let Some(av) = offers.get("availability").cloned()
        {
            map.insert("availability".to_string(), av);
        }
    }
    if !map.contains_key("area")
        && let Some(floor) = map.get("floorSize").cloned()
    {
        map.insert("area".to_string(), floor);
    }
    if !map.contains_key("image_alt")
        && let Some(alt) = first_photo_caption(map)
    {
        map.insert("image_alt".to_string(), serde_json::Value::String(alt));
    }
    let images = collect_media_urls(map);
    if !images.is_empty() {
        map.insert(
            "images".to_string(),
            serde_json::Value::Array(images.into_iter().map(serde_json::Value::String).collect()),
        );
    }
    item
}

fn first_photo_caption(map: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    if let Some(alt) = map
        .get("alt")
        .or_else(|| map.get("caption"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Some(alt.to_string());
    }
    let photos = map.get("photos").and_then(serde_json::Value::as_array)?;
    for photo in photos {
        if let Some(caption) = photo
            .get("caption")
            .or_else(|| photo.get("alt"))
            .or_else(|| photo.get("title"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return Some(caption.to_string());
        }
    }
    None
}

fn collect_media_urls(map: &serde_json::Map<String, serde_json::Value>) -> Vec<String> {
    let mut urls = BTreeSet::new();
    for key in [
        "images",
        "images_uncompressed",
        "photos",
        "thumbnails",
        "small_images",
        "floorplans",
        "floor_plans",
        "image",
        "photo_url",
        "photo",
    ] {
        collect_media_value(map.get(key), &mut urls);
    }
    urls.into_iter().take(40).collect()
}

fn collect_media_value(val: Option<&serde_json::Value>, out: &mut BTreeSet<String>) {
    let Some(val) = val else {
        return;
    };
    match val {
        serde_json::Value::String(s) if looks_like_media_url(s) => {
            out.insert(s.clone());
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_media_value(Some(item), out);
            }
        }
        serde_json::Value::Object(map) => {
            collect_media_value(map.get("url"), out);
            collect_media_value(map.get("src"), out);
            collect_media_value(map.get("contentUrl"), out);
        }
        _ => {}
    }
}

fn looks_like_media_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with('/'))
        && (lower.contains(".jpg")
            || lower.contains(".jpeg")
            || lower.contains(".png")
            || lower.contains(".webp")
            || lower.contains(".gif")
            || lower.contains("/img")
            || lower.contains("/image")
            || lower.contains("/photo")
            || lower.contains("/media")
            || lower.contains("floorplan")
            || lower.contains("/v2/")
            || lower.contains("/v3/"))
}

fn listing_urls_match(left: Option<&str>, right: Option<&str>) -> bool {
    match (left, right) {
        (Some(a), Some(b)) if a == b => true,
        (Some(a), Some(b)) => {
            listing_url_path(a) == listing_url_path(b) && listing_url_path(a).is_some()
        }
        _ => false,
    }
}

fn listing_record_url(item: &serde_json::Value) -> Option<String> {
    item.as_object().and_then(listing_record_url_from_map)
}

fn listing_record_url_from_map(map: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    map.get("url")
        .or_else(|| map.get("href"))
        .or_else(|| map.get("listing_url"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn listing_url_path(raw: &str) -> Option<Vec<String>> {
    let path = if let Ok(url) = url::Url::parse(raw) {
        url.path().to_string()
    } else if raw.starts_with('/') {
        raw.split(['?', '#']).next().unwrap_or(raw).to_string()
    } else if raw.contains('/') {
        format!("/{}", raw.trim_start_matches('/'))
    } else {
        return None;
    };
    let segs: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if segs.is_empty() { None } else { Some(segs) }
}

fn common_prefix_len(paths: &[Vec<String>]) -> usize {
    let Some(first) = paths.first() else {
        return 0;
    };
    let mut n = 0usize;
    while n < first.len() && paths.iter().all(|p| p.get(n) == first.get(n)) {
        n += 1;
    }
    n
}

fn prefer_json_ld_detail(html: &str, items: Vec<serde_json::Value>) -> Vec<serde_json::Value> {
    if items.len() > 1 {
        return items;
    }
    if let Some(detail) = extract_json_ld_detail_listing(html) {
        return vec![normalize_listing_record(detail)];
    }
    items
}

fn extract_json_ld_detail_listing(html: &str) -> Option<serde_json::Value> {
    let re = RE_JSON_LD.as_ref()?;
    for cap in re.captures_iter(html) {
        let Some(body) = cap.get(1) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(body.as_str().trim()) else {
            continue;
        };
        if let Some(found) = find_detail_json_ld(&val) {
            return Some(found);
        }
    }
    None
}

fn extract_detail_listing(html: &str) -> Option<serde_json::Value> {
    if let Some(found) = extract_json_ld_detail_listing(html) {
        return Some(normalize_listing_record(found));
    }
    extract_open_graph_listing(html)
}

fn find_detail_json_ld(val: &serde_json::Value) -> Option<serde_json::Value> {
    match val {
        serde_json::Value::Object(map) => {
            let ty = json_ld_type_name(map.get("@type"));
            if matches!(
                ty.as_deref(),
                Some(
                    "RealEstateListing"
                        | "Product"
                        | "Apartment"
                        | "House"
                        | "SingleFamilyResidence"
                        | "Offer"
                )
            ) {
                return Some(val.clone());
            }
            if let Some(graph) = map.get("@graph")
                && let Some(found) = find_detail_json_ld(graph)
            {
                return Some(found);
            }
            None
        }
        serde_json::Value::Array(arr) => arr.iter().find_map(find_detail_json_ld),
        _ => None,
    }
}

fn extract_open_graph_listing(html: &str) -> Option<serde_json::Value> {
    let title = meta_content(html, "og:title").or_else(|| meta_content(html, "twitter:title"))?;
    let mut rec = serde_json::Map::new();
    rec.insert("title".to_string(), serde_json::Value::String(title));
    if let Some(desc) = meta_content(html, "og:description") {
        rec.insert("description".to_string(), serde_json::Value::String(desc));
    }
    if let Some(url) = meta_content(html, "og:url") {
        rec.insert("url".to_string(), serde_json::Value::String(url));
    }
    let mut images = BTreeSet::new();
    if let Some(img) =
        meta_content(html, "og:image").or_else(|| meta_content(html, "twitter:image"))
    {
        images.insert(img);
    }
    collect_html_gallery_urls(html, &mut images);
    if !images.is_empty() {
        rec.insert(
            "images".to_string(),
            serde_json::Value::Array(images.into_iter().map(serde_json::Value::String).collect()),
        );
    }
    Some(serde_json::Value::Object(rec))
}

fn meta_content(html: &str, key: &str) -> Option<String> {
    let patterns = [
        format!(
            r#"(?is)<meta\b[^>]*(?:property|name)\s*=\s*["']{key}["'][^>]*content\s*=\s*["']([^"']+)["']"#
        ),
        format!(
            r#"(?is)<meta\b[^>]*content\s*=\s*["']([^"']+)["'][^>]*(?:property|name)\s*=\s*["']{key}["']"#
        ),
    ];
    for pat in patterns {
        if let Ok(re) = Regex::new(&pat)
            && let Some(cap) = re.captures(html)
            && let Some(m) = cap.get(1)
        {
            let val = m.as_str().trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn collect_html_gallery_urls(html: &str, out: &mut BTreeSet<String>) {
    let Ok(re) = Regex::new(r#"(?is)<img\b[^>]*\b(?:src|data-src)\s*=\s*["']([^"']+)["']"#) else {
        return;
    };
    for cap in re.captures_iter(html) {
        if let Some(m) = cap.get(1) {
            let url = m.as_str();
            if looks_like_media_url(url) {
                out.insert(url.to_string());
            }
        }
    }
}

fn extract_html_form_query_keys(html: &str) -> Vec<String> {
    let mut keys = BTreeSet::new();
    let Ok(re) = Regex::new(
        r#"(?is)<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["']([A-Za-z0-9_-]{1,64})["']"#,
    ) else {
        return Vec::new();
    };
    for cap in re.captures_iter(html) {
        if let Some(m) = cap.get(1)
            && is_safe_query_key(m.as_str())
        {
            keys.insert(m.as_str().to_string());
        }
    }
    keys.into_iter().take(64).collect()
}

fn extract_rsc_listing_cards(html: &str) -> Vec<serde_json::Value> {
    let mut items = Vec::new();
    let mut sources = vec![html.to_string()];
    if html.contains("__next_f.push")
        && let Some(re) = RE_NEXT_RSC.as_ref()
    {
        for cap in re.captures_iter(html) {
            if let Some(m) = cap.get(1) {
                sources.push(
                    m.as_str()
                        .replace("\\\"", "\"")
                        .replace("\\\\", "\\")
                        .replace("\\/", "/"),
                );
            }
        }
    }
    for source in sources {
        collect_rsc_listing_cards(&source, &mut items);
        if items.len() >= 50 {
            items.truncate(50);
            break;
        }
    }
    items
}

fn collect_rsc_listing_cards(source: &str, out: &mut Vec<serde_json::Value>) {
    let markers = ["\"href\":\"/", "\"url\":\"/", "\"listing_url\":\"/"];
    for marker in markers {
        let mut from = 0usize;
        while let Some(rel) = source.get(from..).and_then(|s| s.find(marker)) {
            let abs = from + rel;
            if let Some(obj) = json_object_around(source, abs)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&obj)
                && val.as_object().is_some_and(looks_like_listing_object)
            {
                out.push(normalize_listing_record(val));
            }
            from = abs + marker.len();
            if out.len() >= 50 {
                return;
            }
        }
    }
}

fn json_object_around(source: &str, idx: usize) -> Option<String> {
    let bytes = source.as_bytes();
    let mut start = idx;
    while start > 0 {
        start -= 1;
        if bytes[start] == b'{' {
            break;
        }
        if idx - start > 4000 {
            return None;
        }
    }
    if bytes.get(start) != Some(&b'{') {
        return None;
    }
    parse_json_object_prefix(source.get(start..)?)
        .ok()
        .map(|v| v.to_string())
}

fn extract_html_listing_cards(html: &str) -> Vec<serde_json::Value> {
    let Ok(re) = Regex::new(r#"(?is)<a\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>"#) else {
        return Vec::new();
    };
    let Ok(img_re) =
        Regex::new(r#"(?is)<img\b[^>]*\b(?:src|data-src)\s*=\s*["']([^"']+)["'][^>]*>"#)
    else {
        return Vec::new();
    };
    let Ok(alt_re) = Regex::new(r#"(?is)\balt\s*=\s*["']([^"']*)["']"#) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for cap in re.captures_iter(html) {
        let Some(href) = cap.get(1).map(|m| m.as_str().trim()) else {
            continue;
        };
        if !looks_like_listing_url(href) {
            continue;
        }
        let inner = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let start = cap.get(0).map(|m| m.start()).unwrap_or(0);
        let window_start = start.saturating_sub(900);
        let window_end = (start + 900).min(html.len());
        let window = html.get(window_start..window_end).unwrap_or("");
        let img_src_alt = img_re.captures(inner).or_else(|| img_re.captures(window));
        let Some(img) = img_src_alt else {
            continue;
        };
        let Some(src) = img.get(1).map(|m| m.as_str()) else {
            continue;
        };
        if !looks_like_media_url(src) {
            continue;
        }
        let mut rec = serde_json::Map::new();
        rec.insert(
            "url".to_string(),
            serde_json::Value::String(href.to_string()),
        );
        rec.insert(
            "image".to_string(),
            serde_json::Value::String(src.to_string()),
        );
        let text = strip_html_tags(inner);
        if !text.is_empty() {
            rec.insert("name".to_string(), serde_json::Value::String(text));
        }
        if let Some(tag) = img.get(0)
            && let Some(alt) = alt_re.captures(tag.as_str())
            && let Some(alt_val) = alt.get(1)
            && !alt_val.as_str().is_empty()
        {
            rec.insert(
                "image_alt".to_string(),
                serde_json::Value::String(alt_val.as_str().to_string()),
            );
            rec.entry("name".to_string())
                .or_insert_with(|| serde_json::Value::String(alt_val.as_str().to_string()));
        }
        items.push(normalize_listing_record(serde_json::Value::Object(rec)));
        if items.len() >= 50 {
            break;
        }
    }
    items
}

fn strip_html_tags(input: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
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
    fn rsc_listing_cards_and_detail_json_ld_include_media_urls() {
        let search = r#"<html><script>self.__next_f.push([1,"{\"filters\":{\"keyword\":\"\",\"minPrice\":\"\"}}"])</script><script>self.__next_f.push([1,"{\"id\":\"L1\",\"title\":\"Sea view\",\"href\":\"/listing/L1-sea-view\",\"image\":\"https://cdn.example.test/a.jpg\",\"price\":\"5200\",\"beds\":3}"])</script></html>"#;
        let extracted = extract_ssr_page_json(search).unwrap();
        assert_eq!(extracted.payload["items"][0]["title"], "Sea view");
        assert_eq!(
            extracted.payload["items"][0]["images"][0],
            "https://cdn.example.test/a.jpg"
        );
        assert!(
            extracted
                .query_keys
                .iter()
                .any(|k| k == "keyword" || k == "minPrice")
        );

        let detail = r#"<html><head><meta property="og:title" content="Sea view"/><meta property="og:image" content="https://cdn.example.test/og.jpg"/><script type="application/ld+json">{"@type":"RealEstateListing","name":"Sea view","url":"https://example.test/listing/L1","image":["https://cdn.example.test/1.jpg","https://cdn.example.test/2.jpg"],"description":"Bright unit","offers":{"price":5200,"availability":"https://schema.org/InStock"},"floorSize":{"value":880}}</script></head></html>"#;
        let got = extract_ssr_page_json(detail).unwrap();
        assert_eq!(got.payload["item"]["description"], "Bright unit");
        assert_eq!(got.payload["item"]["price"], 5200);
        assert!(got.payload["item"]["images"].as_array().unwrap().len() >= 2);

        let cards = r#"<html><body><a href="https://www.era.com.sg/listing/1553-sea-view"><img src="https://cdn.example.test/sea.jpg" alt="Sea view apartment"></a></body></html>"#;
        let html_cards = extract_ssr_page_json(cards).unwrap();
        assert_eq!(
            html_cards.payload["items"][0]["images"][0],
            "https://cdn.example.test/sea.jpg"
        );
        assert_eq!(
            html_cards.payload["items"][0]["image_alt"],
            "Sea view apartment"
        );

        let detail_with_links = r#"<html><body><a href="https://www.era.com.sg/listing/1553-sea-view">listing</a><a href="https://www.era.com.sg/markdown/listing/1553-sea-view">markdown</a><script type="application/ld+json">{"@type":"RealEstateListing","name":"Sea view","url":"https://www.era.com.sg/listing/1553-sea-view","image":["https://cdn.example.test/1.jpg"],"description":"Bright unit","offers":{"price":5200}}</script></body></html>"#;
        let detail_got = extract_ssr_page_json(detail_with_links).unwrap();
        assert_eq!(detail_got.kind, "detail");
        assert_eq!(detail_got.payload["item"]["name"], "Sea view");
        assert_eq!(detail_got.payload["item"]["price"], 5200);
        assert_eq!(
            detail_got.payload["item"]["images"][0],
            "https://cdn.example.test/1.jpg"
        );
    }

    #[test]
    fn json_api_listings_unwrap_nested_photos_and_detail_template() {
        let body = r#"{"data":{"sections":[{"listings":[{"id":"abc","listing_url":"/rent/property/abc","photo_url":"https://cdn.example.test/p.jpg","photos":[{"url":"https://cdn.example.test/p2.jpg"}],"attributes":{"price":3800,"bedrooms":2,"bathrooms":1,"area_size":646}}]}]}}"#;
        let extracted = extract_json_api_payload(body).unwrap();
        assert_eq!(extracted.payload["items"][0]["price"], 3800);
        assert_eq!(extracted.payload["items"][0]["bedrooms"], 2);
        let images = extracted.payload["items"][0]["images"].as_array().unwrap();
        assert!(images.iter().any(|v| v == "https://cdn.example.test/p.jpg"));
        let urls = listing_urls_from_payload(&extracted.payload);
        assert_eq!(
            infer_listing_detail_template(&urls).as_deref(),
            Some("/rent/property/{id}")
        );
        assert_eq!(
            infer_listing_detail_template(&[
                "/listing/apartment-condo/sea-view/m_1".to_string(),
                "/listing/apartment-condo/city/m_2".to_string(),
            ])
            .as_deref(),
            Some("/listing/apartment-condo/{listing_path}")
        );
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
