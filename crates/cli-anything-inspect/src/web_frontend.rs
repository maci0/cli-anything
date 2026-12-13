//! Live web frontend-to-API discovery and synthesis for websites that do not publish
//! an OpenAPI/Swagger specification.
//!
//! Fetches entry HTML and first-party JavaScript bundles via a mockable [`WebFetcher`]
//! (with [`CurlWebFetcher`] for live HTTP/HTTPS), extracts API endpoints via both
//! `oxc_parser` AST traversal and minified-bundle heuristics, optionally probes
//! read-only parameter-free `GET` endpoints for live JSON schema/cassette inference,
//! and synthesizes a deterministic `clispec` v0.3-conformant [`SynthesisBundle`].

use crate::cdp::{HydrationExtraction, extract_web_hydration};
use crate::js_ast::{
    JsEndpointCandidate, JsGraphqlOperation, extract_js_ast_endpoints,
    extract_js_graphql_operations,
};
use crate::{
    SynthesisBundle, deduplicate_command_paths, derive_command_path, describe_verb,
    infer_cardinality_and_pagination, infer_output_fields, to_kebab_flag,
};
use cli_anything_evidence::{
    Confidence, CoverageSummary, ErrorKind, EvidenceLedger, EvidenceRecord, ResidualUnknown,
    SourceKind, ToolError,
};
use cli_anything_ir::clispec::{Cardinality, Effects, OutputKind};
use cli_anything_ir::{
    AuthFlow, ContentEncoding, EndpointSpec, OrderedHeader, ParamLocation, ParamSpec, PolicyMode,
    TargetKind, TargetSpec, TransportProtocol, WireBody, WireExchange, WireRequest, WireResponse,
};
use cli_anything_wire::Redactor;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

/// Configuration for live web frontend inspection and optional read-only `GET` probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebFrontendOptions {
    pub max_bundles: usize,
    pub max_bundle_bytes: usize,
    pub timeout_secs: u64,
    pub probe_get: bool,
    pub max_probes: usize,
}

impl Default for WebFrontendOptions {
    fn default() -> Self {
        Self {
            max_bundles: 48,
            max_bundle_bytes: 4 * 1024 * 1024,
            timeout_secs: 15,
            probe_get: false,
            max_probes: 6,
        }
    }
}

/// Structured discovery report returned by [`inspect_web_frontend_with`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebFrontendReport {
    pub entry_url: String,
    pub bundles_fetched: Vec<String>,
    pub api_origins: Vec<String>,
    pub endpoints: Vec<JsEndpointCandidate>,
    pub hydration: HydrationExtraction,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub graphql_operations: Vec<JsGraphqlOperation>,
    #[serde(default)]
    pub auth_detected: AuthFlow,
}

/// HTTP response returned by a [`WebFetcher`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebResponse {
    pub url: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub body: String,
}

/// Mockable HTTP/HTTPS fetcher abstraction for deterministic offline unit tests and live `curl` fetching.
pub trait WebFetcher {
    fn fetch(
        &self,
        url: &str,
        accept: Option<&str>,
        max_bytes: usize,
        timeout_secs: u64,
    ) -> Result<WebResponse, ToolError>;
}

const CURL_STATUS_MARKER: &str = "\n__CLI_ANYTHING_HTTP_STATUS__:";
const CURL_CTYPE_MARKER: &str = "\n__CLI_ANYTHING_CONTENT_TYPE__:";

/// Standard `curl`-backed [`WebFetcher`] using `User-Agent: cli-anything/0.1`.
///
/// Never bypasses CAPTCHAs or anti-bot walls: HTTP 403/429 or challenge HTML pages
/// are surfaced cleanly as [`ErrorKind::BotChallengeRequired`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CurlWebFetcher;

impl WebFetcher for CurlWebFetcher {
    fn fetch(
        &self,
        url: &str,
        accept: Option<&str>,
        max_bytes: usize,
        timeout_secs: u64,
    ) -> Result<WebResponse, ToolError> {
        let mut cmd = Command::new("curl");
        cmd.args([
            "-sS",
            "-L",
            "--compressed",
            "--max-time",
            &timeout_secs.max(1).to_string(),
            "--max-filesize",
            &max_bytes.max(1024).to_string(),
            "-A",
            "cli-anything/0.1",
            "-w",
            "\n__CLI_ANYTHING_HTTP_STATUS__:%{http_code}\n__CLI_ANYTHING_CONTENT_TYPE__:%{content_type}",
        ]);
        if let Some(accept_val) = accept {
            cmd.args(["-H", &format!("Accept: {accept_val}")]);
        }
        cmd.arg(url);

        let output = cmd.output().map_err(|e| {
            ToolError::new(
                ErrorKind::Network,
                format!("failed to invoke curl for '{url}': {e}"),
            )
            .with_hint("Ensure `curl` is installed and available on PATH")
        })?;

        let raw_stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        if !output.status.success() && !raw_stdout.contains(CURL_STATUS_MARKER) {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(ToolError::new(
                ErrorKind::Network,
                format!("failed to fetch '{url}': {stderr}"),
            ));
        }

        let (body_part, status_and_ctype) = raw_stdout
            .rsplit_once(CURL_STATUS_MARKER)
            .ok_or_else(|| {
                ToolError::new(
                    ErrorKind::Network,
                    format!("malformed curl response metadata for '{url}'"),
                )
            })?;

        let (status_str, ctype_opt) = match status_and_ctype.split_once(CURL_CTYPE_MARKER) {
            Some((st, ct)) => {
                let ct_trimmed = ct.trim();
                let ct_val = if ct_trimmed.is_empty() {
                    None
                } else {
                    Some(ct_trimmed.to_string())
                };
                (st.trim(), ct_val)
            }
            None => (status_and_ctype.trim(), None),
        };

        let status = status_str.parse::<u16>().unwrap_or(0);
        if status == 0 {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(ToolError::new(
                ErrorKind::Network,
                format!("HTTP fetch failed for '{url}': {stderr}"),
            ));
        }

        if body_part.len() > max_bytes {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!(
                    "response from '{url}' exceeded max_bundle_bytes limit ({} > {max_bytes})",
                    body_part.len()
                ),
            ));
        }

        check_bot_challenge_with_ctype(url, status, ctype_opt.as_deref(), body_part)?;

        Ok(WebResponse {
            url: url.to_string(),
            status,
            content_type: ctype_opt,
            body: body_part.to_string(),
        })
    }
}

fn is_script_or_data_url(url: &str) -> bool {
    let path = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .to_ascii_lowercase();
    path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
        || path.ends_with(".json")
}

fn check_bot_challenge_with_ctype(
    url: &str,
    status: u16,
    content_type: Option<&str>,
    body: &str,
) -> Result<(), ToolError> {
    if status == 403 || status == 429 {
        return Err(ToolError::new(
            ErrorKind::BotChallengeRequired,
            format!("target '{url}' returned HTTP {status} (access restricted or bot challenge)"),
        )
        .with_hint(
            "cli-anything never bypasses CAPTCHAs or anti-bot checks; supply an authorized HAR 1.2 capture or official API spec instead",
        ));
    }

    // Never run HTML CAPTCHA/bot-challenge body keyword heuristics on HTTP 200 JS/MJS/JSON
    // bundle or data fetches (which legitimately reference widget/config strings like
    // `captcha`, `cf-turnstile`, or `g-recaptcha` in client-side code).
    if (200..300).contains(&status) {
        if is_script_or_data_url(url) {
            return Ok(());
        }
        if let Some(ct) = content_type {
            let ct_lower = ct.to_ascii_lowercase();
            let is_html_doc = ct_lower.contains("text/html")
                || ct_lower.contains("application/xhtml+xml");
            if !is_html_doc {
                return Ok(());
            }
        }
    }

    let sample_len = body.len().min(8192);
    let prefix = body.get(..sample_len).unwrap_or(body).to_ascii_lowercase();
    let challenge_markers = [
        "cf-browser-verification",
        "challenge-platform",
        "attention required! | cloudflare",
        "just a moment...",
        "verify you are human",
        "checking your browser before accessing",
        "g-recaptcha",
        "h-captcha",
        "cf-turnstile",
        "ddos-guard",
        "perimeterx",
        "datadome",
    ];
    if challenge_markers.iter().any(|m| prefix.contains(m)) {
        return Err(ToolError::new(
            ErrorKind::BotChallengeRequired,
            format!("target '{url}' presented a CAPTCHA or anti-bot challenge page"),
        )
        .with_hint(
            "cli-anything never bypasses CAPTCHAs or anti-bot checks; supply an authorized HAR 1.2 capture or official API spec instead",
        ));
    }
    Ok(())
}

/// Hosts that are third-party analytics, trackers, ads, fonts, or generic CDN libraries
/// rather than first-party application bundles.
const IGNORED_SCRIPT_HOSTS: &[&str] = &[
    "google-analytics.com",
    "googletagmanager.com",
    "googlesyndication.com",
    "doubleclick.net",
    "googleadservices.com",
    "fonts.googleapis.com",
    "ajax.googleapis.com",
    "sentry.io",
    "browser.sentry-cdn.com",
    "segment.io",
    "segment.com",
    "cdn.segment.com",
    "facebook.net",
    "connect.facebook.net",
    "cloudflareinsights.com",
    "static.cloudflareinsights.com",
    "plausible.io",
    "hotjar.com",
    "static.hotjar.com",
    "intercom.io",
    "widget.intercom.io",
    "mixpanel.com",
    "cdn.mxpnl.com",
    "amplitude.com",
    "clarity.ms",
    "newrelic.com",
    "js-agent.newrelic.com",
    "datadoghq.com",
    "datadoghq-browser-agent.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "code.jquery.com",
    "polyfill.io",
    "recaptcha.net",
    "hcaptcha.com",
    "challenges.cloudflare.com",
];

fn is_ignored_script_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    IGNORED_SCRIPT_HOSTS
        .iter()
        .any(|blocked| lower == *blocked || lower.ends_with(&format!(".{blocked}")))
}

fn is_ignored_script_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("plausible")
        || lower.contains("google-analytics")
        || lower.contains("gtag")
        || lower.ends_with("/analytics.js")
        || lower.ends_with("/fbevents.js")
}

/// Extracts `<script ... src="...">` and `<link ... rel="modulepreload" href="...">` URLs
/// from HTML, resolves relative paths against `entry_url`, filters analytics/tracker/ad/font/CDN
/// library hosts, deduplicates, and sorts deterministically.
pub fn extract_script_urls(entry_url: &str, html: &str) -> Vec<String> {
    let Ok(base) = url::Url::parse(entry_url) else {
        return Vec::new();
    };
    let mut urls = BTreeSet::new();

    // 1. <script ... src="...">
    if let Ok(tag_re) = Regex::new(r#"(?is)<script\b([^>]*)>"#)
        && let Ok(src_re) = Regex::new(r#"(?is)\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#)
    {
        for cap in tag_re.captures_iter(html) {
            if let Some(attrs) = cap.get(1)
                && let Some(src_cap) = src_re.captures(attrs.as_str())
                && let Some(raw_src) = src_cap
                    .get(1)
                    .or_else(|| src_cap.get(2))
                    .or_else(|| src_cap.get(3))
            {
                maybe_insert_script_url(&base, raw_src.as_str().trim(), &mut urls);
            }
        }
    }

    // 2. <link ... rel="modulepreload" ... href="..."> or <link ... rel="preload" as="script" ... href="...">
    if let Ok(link_re) = Regex::new(r#"(?is)<link\b([^>]*)>"#)
        && let Ok(rel_re) =
            Regex::new(r#"(?is)\brel\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#)
        && let Ok(as_re) =
            Regex::new(r#"(?is)\bas\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#)
        && let Ok(href_re) =
            Regex::new(r#"(?is)\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#)
    {
        for cap in link_re.captures_iter(html) {
            let Some(attrs) = cap.get(1).map(|m| m.as_str()) else {
                continue;
            };
            let rel_val = rel_re
                .captures(attrs)
                .and_then(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)))
                .map(|m| m.as_str());
            let is_modulepreload = rel_val.is_some_and(|val| {
                val.split_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("modulepreload"))
            });
            let is_script_preload = rel_val.is_some_and(|val| {
                val.split_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("preload"))
            }) && as_re
                .captures(attrs)
                .and_then(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)))
                .is_some_and(|m| m.as_str().trim().eq_ignore_ascii_case("script"));
            if !is_modulepreload && !is_script_preload {
                continue;
            }
            if let Some(href_cap) = href_re.captures(attrs)
                && let Some(raw_href) = href_cap
                    .get(1)
                    .or_else(|| href_cap.get(2))
                    .or_else(|| href_cap.get(3))
            {
                maybe_insert_script_url(&base, raw_href.as_str().trim(), &mut urls);
            }
        }
    }

    urls.into_iter().collect()
}

fn maybe_insert_script_url(base: &url::Url, raw: &str, out: &mut BTreeSet<String>) {
    if raw.is_empty() || raw.starts_with("data:") || raw.starts_with("javascript:") {
        return;
    }
    let Ok(resolved) = base.join(raw) else {
        return;
    };
    if !matches!(resolved.scheme(), "http" | "https") {
        return;
    }
    if let Some(host) = resolved.host_str()
        && is_ignored_script_host(host)
    {
        return;
    }
    if is_ignored_script_path(resolved.path()) {
        return;
    }
    out.insert(resolved.to_string());
}

/// Inspects a live web frontend URL using [`CurlWebFetcher`].
pub fn inspect_web_frontend(
    entry_url: &str,
    opts: &WebFrontendOptions,
) -> Result<WebFrontendReport, ToolError> {
    inspect_web_frontend_with(entry_url, opts, &CurlWebFetcher)
}

/// Inspects a web frontend URL using a custom [`WebFetcher`] (deterministic for offline tests).
pub fn inspect_web_frontend_with<F: WebFetcher>(
    entry_url: &str,
    opts: &WebFrontendOptions,
    fetcher: &F,
) -> Result<WebFrontendReport, ToolError> {
    let parsed_entry = url::Url::parse(entry_url).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid web URL '{entry_url}': {e}"),
        )
    })?;
    if !matches!(parsed_entry.scheme(), "http" | "https") {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("unsupported URL scheme '{}'; expected http:// or https://", parsed_entry.scheme()),
        ));
    }

    let entry_origin = parsed_entry.origin().ascii_serialization();
    let entry_host = parsed_entry.host_str().unwrap_or_default().to_ascii_lowercase();

    let html_resp = fetcher.fetch(
        entry_url,
        Some("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
        opts.max_bundle_bytes,
        opts.timeout_secs,
    )?;
    check_bot_challenge_with_ctype(
        entry_url,
        html_resp.status,
        html_resp.content_type.as_deref(),
        &html_resp.body,
    )?;
    if !(200..300).contains(&html_resp.status) {
        return Err(ToolError::new(
            ErrorKind::Network,
            format!("entry URL '{entry_url}' returned HTTP {}", html_resp.status),
        ));
    }

    let hydration = extract_web_hydration(&html_resp.body);
    let script_urls = extract_script_urls(entry_url, &html_resp.body);

    let mut bundles_fetched = Vec::new();
    let mut api_origins = BTreeSet::new();
    if is_valid_api_origin(&entry_origin) {
        api_origins.insert(entry_origin.clone());
    }
    for origin in extract_declared_api_origins(&html_resp.body, &entry_host) {
        if is_valid_api_origin(&origin) {
            api_origins.insert(origin);
        }
    }

    let mut auth_signals = SpaAuthSignals::default();
    auth_signals.scan_source(&html_resp.body);

    let mut endpoint_map: BTreeMap<(String, String), JsEndpointCandidate> = BTreeMap::new();
    let mut ast_resolved_paths: BTreeSet<String> = BTreeSet::new();
    let mut graphql_ops: BTreeSet<JsGraphqlOperation> = extract_js_graphql_operations(&html_resp.body)
        .into_iter()
        .collect();

    // Seed with hydration-discovered routes.
    for route in &hydration.api_routes {
        if let Some((origin_opt, clean_path)) =
            normalize_and_filter_api_candidate(route, &entry_origin, &entry_host)
        {
            if let Some(origin) = origin_opt
                && is_valid_api_origin(&origin)
            {
                api_origins.insert(origin);
            }
            record_candidate(
                &mut endpoint_map,
                "GET".to_string(),
                clean_path,
                "html:hydration".to_string(),
            );
        }
    }

    // Also run minified fallback over inline scripts in HTML.
    for cand in extract_minified_bundle_endpoints(&html_resp.body, &entry_origin, &entry_host) {
        if let Some((origin_opt, clean_path)) =
            normalize_and_filter_api_candidate(&cand.path, &entry_origin, &entry_host)
        {
            if let Some(origin) = origin_opt
                && is_valid_api_origin(&origin)
            {
                api_origins.insert(origin);
            }
            record_candidate(&mut endpoint_map, cand.method, clean_path, cand.call_site);
        }
    }

    // Prioritize entry scripts (e.g. `/entry/`, `app.`, `main.`, `index.`) deterministically ahead
    // of generic preloaded chunks when `script_urls.len() > opts.max_bundles`, and reserve up to
    // 1/4 of the bundle budget (max 8) for 1-hop Vite/Nuxt/Rollup/SvelteKit dynamic chunks.
    let ordered_hop0 = prioritize_hop0_scripts(&script_urls);
    let hop1_reserve = if ordered_hop0.len() > opts.max_bundles && opts.max_bundles >= 4 {
        (opts.max_bundles / 4).min(8)
    } else {
        0
    };
    let hop0_initial_cap = opts.max_bundles.saturating_sub(hop1_reserve);

    let mut attempted_urls: BTreeSet<String> = BTreeSet::new();
    let mut hop1_chunk_urls: BTreeSet<String> = BTreeSet::new();
    let mut deferred_hop0: Vec<String> = Vec::new();

    // Helper closure-style macro/loop: process one fetched JS bundle.
    let mut process_bundle = |bundle_url: &str, body: &str| {
        auth_signals.scan_source(body);
        for origin in extract_declared_api_origins(body, &entry_host) {
            if is_valid_api_origin(&origin) {
                api_origins.insert(origin);
            }
        }
        for op in extract_js_graphql_operations(body) {
            graphql_ops.insert(op);
        }

        let filename = url::Url::parse(bundle_url)
            .ok()
            .and_then(|u| {
                u.path_segments()
                    .and_then(|mut s| s.next_back())
                    .map(ToString::to_string)
            })
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "bundle.js".to_string());

        // (a) Real oxc_parser AST extraction.
        if let Ok(ast_cands) = extract_js_ast_endpoints(body, &filename) {
            for cand in ast_cands {
                if let Some((origin_opt, clean_path)) =
                    normalize_and_filter_api_candidate(&cand.path, &entry_origin, &entry_host)
                {
                    if let Some(origin) = origin_opt
                        && is_valid_api_origin(&origin)
                    {
                        api_origins.insert(origin);
                    }
                    ast_resolved_paths.insert(clean_path.clone());
                    record_candidate(
                        &mut endpoint_map,
                        cand.method,
                        clean_path,
                        format!("ast:{}:{}", filename, cand.call_site),
                    );
                }
            }
        }

        // (b) Minified-bundle fallback string/route extraction.
        // Skip low-confidence `string_literal` GET guesses for paths whose HTTP verb(s)
        // were already resolved accurately from AST call sites.
        for cand in extract_minified_bundle_endpoints(body, &entry_origin, &entry_host) {
            if let Some((origin_opt, clean_path)) =
                normalize_and_filter_api_candidate(&cand.path, &entry_origin, &entry_host)
            {
                if let Some(origin) = origin_opt
                    && is_valid_api_origin(&origin)
                {
                    api_origins.insert(origin);
                }
                if matches!(
                    cand.call_site.as_str(),
                    "string_literal" | "template_literal" | "absolute_url" | "api_origin_url"
                ) && ast_resolved_paths.contains(&clean_path)
                {
                    continue;
                }
                record_candidate(
                    &mut endpoint_map,
                    cand.method,
                    clean_path,
                    format!("bundle:{}:{}", filename, cand.call_site),
                );
            }
        }
    };

    // Pass 1: Fetch hop-0 scripts up to `hop0_initial_cap`.
    for bundle_url in ordered_hop0 {
        if bundles_fetched.len() >= hop0_initial_cap {
            deferred_hop0.push(bundle_url);
            continue;
        }
        if !attempted_urls.insert(bundle_url.clone()) {
            continue;
        }
        let resp = match fetcher.fetch(
            &bundle_url,
            Some("application/javascript,text/javascript,*/*;q=0.8"),
            opts.max_bundle_bytes,
            opts.timeout_secs,
        ) {
            Ok(r) => r,
            Err(err) if err.kind == ErrorKind::BotChallengeRequired => return Err(err),
            Err(_) => continue,
        };
        if !(200..300).contains(&resp.status) {
            continue;
        }
        bundles_fetched.push(bundle_url.clone());
        for chunk_url in extract_dynamic_chunk_urls(&bundle_url, &resp.body, &entry_host) {
            if !attempted_urls.contains(&chunk_url) {
                hop1_chunk_urls.insert(chunk_url);
            }
        }
        process_bundle(&bundle_url, &resp.body);
    }

    // Pass 2: Follow 1-hop dynamic/static JS chunks discovered in hop-0 bundles (capped by `opts.max_bundles`).
    for chunk_url in hop1_chunk_urls {
        if bundles_fetched.len() >= opts.max_bundles {
            break;
        }
        if !attempted_urls.insert(chunk_url.clone()) {
            continue;
        }
        let resp = match fetcher.fetch(
            &chunk_url,
            Some("application/javascript,text/javascript,*/*;q=0.8"),
            opts.max_bundle_bytes,
            opts.timeout_secs,
        ) {
            Ok(r) => r,
            Err(err) if err.kind == ErrorKind::BotChallengeRequired => return Err(err),
            Err(_) => continue,
        };
        if !(200..300).contains(&resp.status) {
            continue;
        }
        bundles_fetched.push(chunk_url.clone());
        process_bundle(&chunk_url, &resp.body);
    }

    // Pass 3: If hop-1 chunks did not consume the remaining budget, fetch deferred hop-0 scripts.
    for bundle_url in deferred_hop0 {
        if bundles_fetched.len() >= opts.max_bundles {
            break;
        }
        if !attempted_urls.insert(bundle_url.clone()) {
            continue;
        }
        let resp = match fetcher.fetch(
            &bundle_url,
            Some("application/javascript,text/javascript,*/*;q=0.8"),
            opts.max_bundle_bytes,
            opts.timeout_secs,
        ) {
            Ok(r) => r,
            Err(err) if err.kind == ErrorKind::BotChallengeRequired => return Err(err),
            Err(_) => continue,
        };
        if !(200..300).contains(&resp.status) {
            continue;
        }
        bundles_fetched.push(bundle_url.clone());
        process_bundle(&bundle_url, &resp.body);
    }

    let endpoints = deduplicate_structural_candidates(endpoint_map.into_values().collect());
    auth_signals.scan_endpoints(&endpoints, &entry_origin);
    let auth_detected = auth_signals.into_auth_flow("API");

    Ok(WebFrontendReport {
        entry_url: entry_url.to_string(),
        bundles_fetched,
        api_origins: api_origins.into_iter().collect(),
        endpoints,
        hydration,
        graphql_operations: graphql_ops.into_iter().collect(),
        auth_detected,
    })
}

/// Deterministically prioritizes likely application entry bundles (`/entry/`, `app`, `main`, `index`)
/// ahead of generic hashed chunks while keeping strict lexicographical ordering within each tier.
fn prioritize_hop0_scripts(urls: &[String]) -> Vec<String> {
    let mut high = BTreeSet::new();
    let mut normal = BTreeSet::new();
    for u in urls {
        let lower = u.to_ascii_lowercase();
        let is_entry = lower.contains("/entry/")
            || lower.contains("/app.")
            || lower.contains("/main.")
            || lower.contains("/index.")
            || lower.contains("/runtime");
        if is_entry {
            high.insert(u.clone());
        } else {
            normal.insert(u.clone());
        }
    }
    high.into_iter().chain(normal).collect()
}

/// Extracts 1-hop Vite/Nuxt/Rollup/SvelteKit dynamic `import(...)`, relative ES `from "..."`,
/// and framework chunk path references from a JS bundle, resolving relative to `bundle_url`
/// and restricting to the first-party host/registrable domain.
pub(crate) fn extract_dynamic_chunk_urls(
    bundle_url: &str,
    source: &str,
    entry_host: &str,
) -> Vec<String> {
    let Ok(base) = url::Url::parse(bundle_url) else {
        return Vec::new();
    };
    let entry_reg = registrable_domain(entry_host);
    let mut out = BTreeSet::new();

    let patterns = [
        // Dynamic ES import("./chunk.js"), import('../nodes/1.js'), import(`../nodes/2.js`)
        r#"\bimport\s*\(\s*["'`]([^"'`\s()${}]{1,200}\.m?js(?:\?[^"'`\s()]*)?)["'`]\s*\)"#,
        // Static relative ES imports: from"./chunks/api.js" or from '../chunks/api.mjs'
        r#"\bfrom\s*["'](\.\.?/[^"'\s]{1,200}\.m?js(?:\?[^"'\s]*)?)["']"#,
        // Vite / Nuxt / SvelteKit absolute chunk paths: "/_nuxt/foo.js", "/_assets/bar.js", "/assets/baz.js", "/_app/immutable/..."
        r#"["'](/(?:_nuxt|_assets|_app/immutable|assets)/[A-Za-z0-9_./-]{1,200}\.m?js)["']"#,
    ];

    for pat in patterns {
        if let Ok(re) = Regex::new(pat) {
            for cap in re.captures_iter(source) {
                if let Some(m) = cap.get(1) {
                    let raw = m.as_str().trim();
                    if raw.is_empty() || raw.contains("${") {
                        continue;
                    }
                    let Ok(resolved) = base.join(raw) else {
                        continue;
                    };
                    if !matches!(resolved.scheme(), "http" | "https") {
                        continue;
                    }
                    let Some(host) = resolved.host_str() else {
                        continue;
                    };
                    let host_lower = host.to_ascii_lowercase();
                    let same_party = host_lower == entry_host
                        || entry_reg.as_ref().is_some_and(|dom| {
                            host_lower == *dom || host_lower.ends_with(&format!(".{dom}"))
                        });
                    if !same_party || is_ignored_script_host(&host_lower) {
                        continue;
                    }
                    if is_ignored_script_path(resolved.path()) {
                        continue;
                    }
                    out.insert(resolved.to_string());
                }
            }
        }
    }

    out.into_iter().collect()
}

#[derive(Debug, Default)]
struct SpaAuthSignals {
    has_bearer_header: bool,
    has_oauth_endpoint: bool,
    has_credentials_include: bool,
    csrf_header: Option<String>,
    login_url: Option<String>,
    has_session_endpoint: bool,
}

impl SpaAuthSignals {
    fn scan_source(&mut self, source: &str) {
        if !self.has_bearer_header {
            // Look for explicit `Authorization: Bearer ...` or `"Bearer " + ...` / `` `Bearer ${...}` ``
            let has_bearer = Regex::new(
                r#"(?i)(?:["']?authorization["']?\s*[:=,\]]\s*["'`]\s*bearer\b|\bbearer\s+\$\{|["']bearer\s+["']\s*\+)"#,
            )
            .is_ok_and(|re| re.is_match(source));
            if has_bearer {
                self.has_bearer_header = true;
            }
        }

        if self.csrf_header.is_none() {
            for (needle, canonical) in [
                ("x-xsrf-token", "X-XSRF-TOKEN"),
                ("x-csrf-token", "X-CSRF-Token"),
                ("x-csrftoken", "X-CSRFToken"),
            ] {
                if source.to_ascii_lowercase().contains(needle) {
                    self.csrf_header = Some(canonical.to_string());
                    break;
                }
            }
        }

        if !self.has_credentials_include {
            let has_creds = Regex::new(
                r#"(?:credentials\s*:\s*["']include["']|\bwithCredentials\s*[:=]\s*true\b)"#,
            )
            .is_ok_and(|re| re.is_match(source));
            if has_creds {
                self.has_credentials_include = true;
            }
        }
    }

    fn scan_endpoints(&mut self, endpoints: &[JsEndpointCandidate], entry_origin: &str) {
        for ep in endpoints {
            let lower = ep.path.to_ascii_lowercase();
            if lower.contains("/oauth/") || lower.contains("/oauth2/") || lower == "/auth/token" {
                self.has_oauth_endpoint = true;
            }
            if lower.starts_with("/auth/")
                || lower.contains("/account/login")
                || lower.contains("/api/private/session")
                || lower.ends_with("/session")
                || lower.ends_with("/login")
                || lower.contains("/login/")
                || lower == "/api/v1/me"
                || lower == "/api/me"
            {
                self.has_session_endpoint = true;
                if self.login_url.is_none()
                    && (lower.contains("/login") || lower.starts_with("/auth/"))
                {
                    self.login_url = Some(format!("{entry_origin}{}", ep.path));
                }
            }
        }
    }

    fn into_auth_flow(self, env_prefix: &str) -> AuthFlow {
        if self.has_bearer_header {
            return AuthFlow::BearerToken {
                env_var: format!("{env_prefix}_TOKEN"),
                refresh_url: None,
            };
        }
        if self.csrf_header.is_some()
            || self.has_credentials_include
            || self.has_session_endpoint
        {
            return AuthFlow::BrowserSession {
                login_url: self.login_url.unwrap_or_default(),
                cookie_names: vec!["session".to_string()],
                csrf_header: self.csrf_header,
            };
        }
        if self.has_oauth_endpoint {
            return AuthFlow::BearerToken {
                env_var: format!("{env_prefix}_TOKEN"),
                refresh_url: None,
            };
        }
        AuthFlow::None
    }
}

/// Rejects malformed or templated origins such as `https://{endpoint}`, `https://${host}`, or origins with whitespace.
fn is_valid_api_origin(origin: &str) -> bool {
    if origin.is_empty()
        || origin.contains('{')
        || origin.contains('}')
        || origin.contains('$')
        || origin.chars().any(char::is_whitespace)
    {
        return false;
    }
    let lower = origin.to_ascii_lowercase();
    if lower.contains("%7b") || lower.contains("%7d") || lower.contains("%24") {
        return false;
    }
    let Ok(parsed) = url::Url::parse(origin) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https")
        && parsed.host_str().is_some_and(|h| {
            let hl = h.to_ascii_lowercase();
            !hl.is_empty()
                && !hl.contains('{')
                && !hl.contains('}')
                && !hl.contains('$')
                && !hl.contains("%7b")
                && !hl.contains("%7d")
                && !hl.contains("%24")
        })
}

/// Extracts dedicated first-party API origins (e.g. `https://api.modrinth.com`, `https://graphql.anilist.co`)
/// declared in HTML runtime config (`__NUXT_DATA__`, `__NEXT_DATA__`) or JS bundles, even when
/// referenced as a bare base URL like `https://api.modrinth.com/v2/`.
fn extract_declared_api_origins(source: &str, entry_host: &str) -> BTreeSet<String> {
    let mut origins = BTreeSet::new();
    let Some(base_dom) = registrable_domain(entry_host) else {
        return origins;
    };
    let Ok(re) = Regex::new(
        r#"https?://(?:api|graphql|[a-z0-9-]+-api)\.[A-Za-z0-9.-]+(?::[0-9]+)?"#,
    ) else {
        return origins;
    };
    for m in re.find_iter(source) {
        if let Ok(parsed) = url::Url::parse(m.as_str())
            && let Some(host) = parsed.host_str()
        {
            let lower = host.to_ascii_lowercase();
            let serialized = parsed.origin().ascii_serialization();
            if is_valid_api_origin(&serialized)
                && !is_noisy_host(&lower)
                && (lower == format!("api.{base_dom}")
                    || lower == format!("graphql.{base_dom}")
                    || lower.ends_with(&format!(".{base_dom}")))
            {
                origins.insert(serialized);
            }
        }
    }
    origins
}

/// Collapses structurally identical parameterized routes (e.g. `GET /v3/collection/{C4}` and
/// `GET /v3/collection/{x4}` from minified bundles) into one deterministic candidate, preferring
/// the more descriptive parameter name.
fn deduplicate_structural_candidates(
    candidates: Vec<JsEndpointCandidate>,
) -> Vec<JsEndpointCandidate> {
    let mut by_shape: BTreeMap<(String, String), JsEndpointCandidate> = BTreeMap::new();
    for cand in candidates {
        let shape: String = cand
            .path
            .split('/')
            .map(|seg| {
                if seg.starts_with('{') && seg.ends_with('}') {
                    "{}"
                } else {
                    seg
                }
            })
            .collect::<Vec<_>>()
            .join("/");
        let key = (cand.method.clone(), shape);
        match by_shape.get(&key) {
            Some(existing) => {
                if param_descriptiveness_score(&cand.path)
                    > param_descriptiveness_score(&existing.path)
                {
                    by_shape.insert(key, cand);
                }
            }
            None => {
                by_shape.insert(key, cand);
            }
        }
    }
    let mut out: Vec<JsEndpointCandidate> = by_shape.into_values().collect();
    out.sort_by(|a, b| a.method.cmp(&b.method).then_with(|| a.path.cmp(&b.path)));
    out
}

fn param_descriptiveness_score(path: &str) -> usize {
    path.split('/')
        .filter_map(|seg| seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
        .map(|name| {
            let len_score = name.len().min(20);
            let has_lower_word = name.len() >= 3 && name.chars().all(|c| c.is_ascii_lowercase() || c == '_');
            len_score + if has_lower_word { 10 } else { 0 }
        })
        .sum()
}

fn record_candidate(
    map: &mut BTreeMap<(String, String), JsEndpointCandidate>,
    method: String,
    path: String,
    call_site: String,
) {
    let norm_method = match method.trim().to_ascii_uppercase().as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        _ => "GET",
    }
    .to_string();

    let key = (norm_method.clone(), path.clone());
    map.entry(key).or_insert(JsEndpointCandidate {
        method: norm_method,
        path,
        call_site,
    });
}

/// Minified-bundle fallback extractor handling `fetch`, `XMLHttpRequest.open`, quoted/template
/// `/api/...`, `/v1/...`, `/graphql`, `/_next/data/...`, and cross-origin `https://api.<site>/...`.
fn extract_minified_bundle_endpoints(
    source: &str,
    entry_origin: &str,
    entry_host: &str,
) -> Vec<JsEndpointCandidate> {
    let mut out = Vec::new();

    // 1. XMLHttpRequest.open("METHOD", "/path" or `template`)
    if let Ok(re) = Regex::new(
        r#"\.open\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD)["']\s*,\s*["'`]([^"'`\r\n]{2,200})["'`]"#,
    ) {
        for cap in re.captures_iter(source) {
            if let (Some(m), Some(p)) = (cap.get(1), cap.get(2)) {
                out.push(JsEndpointCandidate {
                    method: m.as_str().to_ascii_uppercase(),
                    path: normalize_template_placeholders(p.as_str()),
                    call_site: "xhr.open".to_string(),
                });
            }
        }
    }

    // 2. Quoted relative API paths: "/api/...", "/v1/...", "/graphql", "/_next/data/..."
    if let Ok(re) = Regex::new(
        r#"["'](/(?:api|v[0-9]+|graphql|_next/data)(?:/[A-Za-z0-9_.:{}-]+)*)["']"#,
    ) {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let path = m.as_str().to_string();
                let method = if path == "/graphql" { "POST" } else { "GET" };
                out.push(JsEndpointCandidate {
                    method: method.to_string(),
                    path,
                    call_site: "string_literal".to_string(),
                });
            }
        }
    }

    // 3. Template literal API paths: `/api/v1/crates/${name}/versions`
    if let Ok(re) = Regex::new(
        r#"`(/(?:api|v[0-9]+|graphql|_next/data)(?:/[^`\r\n]{1,160})?)`"#,
    ) {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let normalized = normalize_template_placeholders(m.as_str());
                let method = if normalized == "/graphql" { "POST" } else { "GET" };
                out.push(JsEndpointCandidate {
                    method: method.to_string(),
                    path: normalized,
                    call_site: "template_literal".to_string(),
                });
            }
        }
    }

    // 4. Cross-origin or same-origin absolute API URLs:
    //    https://api.<site>/..., https://<host>/api/..., https://<host>/v1/..., https://<host>/graphql
    if let Ok(re) = Regex::new(
        r#"["'`](https?://[A-Za-z0-9.-]+(?::[0-9]+)?/(?:api|v[0-9]+|graphql|[A-Za-z0-9_.-]+/api)(?:/[^"'`\s\r\n]{1,160})?)["'`]"#,
    ) {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let raw = normalize_template_placeholders(m.as_str());
                if is_plausible_api_origin_url(&raw, entry_origin, entry_host) {
                    let method = if raw.ends_with("/graphql") { "POST" } else { "GET" };
                    out.push(JsEndpointCandidate {
                        method: method.to_string(),
                        path: raw,
                        call_site: "absolute_url".to_string(),
                    });
                }
            }
        }
    }

    // 5. Cross-origin `https://api.<registrable-domain>/...` even without `/api/` prefix.
    if let Some(base_domain) = registrable_domain(entry_host)
        && let Ok(re) = Regex::new(
            r#"["'`](https?://api\.[A-Za-z0-9.-]+(?::[0-9]+)?/[A-Za-z0-9_./:${}-]{1,160})["'`]"#,
        )
    {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let raw = normalize_template_placeholders(m.as_str());
                if let Ok(u) = url::Url::parse(&raw)
                    && let Some(h) = u.host_str()
                    && (h == format!("api.{base_domain}") || h.ends_with(&format!(".{base_domain}")))
                {
                    out.push(JsEndpointCandidate {
                        method: "GET".to_string(),
                        path: raw,
                        call_site: "cross_origin_api".to_string(),
                    });
                }
            }
        }
    }

    out
}

fn normalize_template_placeholders(raw: &str) -> String {
    let no_query = raw.split(['?', '#']).next().unwrap_or(raw).trim();
    let mut out = String::with_capacity(no_query.len());
    let mut rest = no_query;
    let mut counter = 0usize;
    while let Some(idx) = rest.find("${") {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 2..];
        let Some(close) = after.find('}') else {
            return out;
        };
        let expr = after[..close].trim();
        let inner = expr
            .strip_prefix("encodeURIComponent(")
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(expr)
            .trim();
        let candidate = inner.rsplit('.').next().unwrap_or(inner).trim();
        let cleaned: String = candidate
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let param_name = if cleaned.is_empty()
            || cleaned.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            counter += 1;
            format!("param_{counter}")
        } else {
            cleaned
        };
        out.push('{');
        out.push_str(&param_name);
        out.push('}');
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

fn registrable_domain(host: &str) -> Option<String> {
    let parts: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 2 {
        Some(format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]))
    } else {
        None
    }
}

/// Noisy third-party / XML / documentation / social / ad hosts that frequently appear inside JS bundles.
const NOISY_URL_HOSTS: &[&str] = &[
    "w3.org",
    "www.w3.org",
    "schema.org",
    "xmlns.com",
    "purl.org",
    "mozilla.org",
    "developer.mozilla.org",
    "reactjs.org",
    "react.dev",
    "vuejs.org",
    "svelte.dev",
    "nextjs.org",
    "github.com",
    "raw.githubusercontent.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    "youtu.be",
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "cloudflare.com",
    "ethicalads.io",
    "posthog.com",
    "matomo.cloud",
    "bugsnag.com",
    "rollbar.com",
    "launchdarkly.com",
    "example.com",
    "example.org",
    "localhost",
    "127.0.0.1",
];

/// Static asset extensions that are never API endpoints.
const STATIC_ASSET_EXTS: &[&str] = &[
    ".js", ".mjs", ".cjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3", ".wav", ".pdf",
    ".wasm", ".zip", ".gz", ".br", ".txt", ".xml", ".html", ".htm",
];

fn is_noisy_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let noisy_prefix = lower.starts_with("analytics.")
        || lower.starts_with("telemetry.")
        || lower.starts_with("metrics.")
        || lower.starts_with("tracking.")
        || lower.starts_with("ads.")
        || lower.starts_with("ad.");
    noisy_prefix
        || is_ignored_script_host(&lower)
        || NOISY_URL_HOSTS
            .iter()
            .any(|h| lower == *h || lower.ends_with(&format!(".{h}")))
}

fn is_plausible_api_origin_url(raw: &str, entry_origin: &str, entry_host: &str) -> bool {
    let authority_part = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .and_then(|s| s.split('/').next())
        .unwrap_or("");
    if authority_part.is_empty()
        || authority_part.contains('{')
        || authority_part.contains('}')
        || authority_part.contains('$')
        || authority_part.chars().any(char::is_whitespace)
    {
        return false;
    }
    let Ok(u) = url::Url::parse(raw) else {
        return false;
    };
    let origin = u.origin().ascii_serialization();
    if !is_valid_api_origin(&origin) {
        return false;
    }
    let Some(host) = u.host_str() else {
        return false;
    };
    if is_noisy_host(host) {
        return false;
    }
    if origin == entry_origin {
        return true;
    }
    let lower_host = host.to_ascii_lowercase();
    if let Some(base_dom) = registrable_domain(entry_host)
        && (lower_host == base_dom || lower_host.ends_with(&format!(".{base_dom}")))
    {
        return true;
    }
    // Allow explicit `api.*` or `*-api.*` hosts that have an `/api/` or `/v1/` path.
    lower_host.starts_with("api.")
        || lower_host.contains("-api.")
        || u.path().starts_with("/api/")
        || u.path().starts_with("/v1/")
        || u.path().starts_with("/v2/")
}

fn singularize_parent_noun(raw_seg: &str) -> String {
    let lower = raw_seg
        .strip_suffix(".json")
        .or_else(|| raw_seg.strip_suffix(".xml"))
        .unwrap_or(raw_seg)
        .to_ascii_lowercase();
    let cleaned: String = lower
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        return "item".to_string();
    }
    if trimmed.len() > 4 && trimmed.ends_with("ies") {
        format!("{}y", &trimmed[..trimmed.len() - 3])
    } else if trimmed.len() > 4
        && (trimmed.ends_with("sses")
            || trimmed.ends_with("xes")
            || trimmed.ends_with("ches")
            || trimmed.ends_with("shes"))
    {
        trimmed[..trimmed.len() - 2].to_string()
    } else if trimmed.len() > 2 && trimmed.ends_with('s') && !trimmed.ends_with("ss") {
        trimmed[..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn semantic_param_name_for_minified(normalized_segments: &[String]) -> String {
    let parent = normalized_segments
        .iter()
        .rev()
        .find(|s| {
            !s.starts_with('{')
                && !matches!(s.to_ascii_lowercase().as_str(), "api" | "ws" | "js" | "rest")
                && !(s.starts_with('v') && s.len() > 1 && s[1..].chars().all(|c| c.is_ascii_digit()))
        })
        .map(|s| singularize_parent_noun(s))
        .unwrap_or_else(|| "item".to_string());
    let base = format!("{parent}_id");
    let candidate = format!("{{{base}}}");
    if !normalized_segments.contains(&candidate) {
        return base;
    }
    let mut idx = 2usize;
    loop {
        let alt = format!("{base}_{idx}");
        if !normalized_segments.contains(&format!("{{{alt}}}")) {
            return alt;
        }
        idx += 1;
    }
}

/// Validates, normalizes, and filters a candidate API path or URL.
/// Returns `Some((optional_origin, normalized_path))` if it is a clean API endpoint.
fn normalize_and_filter_api_candidate(
    raw: &str,
    entry_origin: &str,
    entry_host: &str,
) -> Option<(Option<String>, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 220 {
        return None;
    }

    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed).trim();
    if without_query.is_empty() {
        return None;
    }

    let (origin_opt, raw_path) =
        if without_query.starts_with("http://") || without_query.starts_with("https://") {
            if !is_plausible_api_origin_url(without_query, entry_origin, entry_host) {
                return None;
            }
            let parsed = url::Url::parse(without_query).ok()?;
            let host = parsed.host_str()?;
            if is_noisy_host(host) {
                return None;
            }
            let origin = parsed.origin().ascii_serialization();
            if !is_valid_api_origin(&origin) {
                return None;
            }
            let unescaped_path = parsed
                .path()
                .replace("%7B", "{")
                .replace("%7D", "}")
                .replace("%7b", "{")
                .replace("%7d", "}");
            (Some(origin), unescaped_path)
        } else if without_query.starts_with('/') {
            (None, without_query.to_string())
        } else {
            return None;
        };

    // Collapse duplicate slashes and trim trailing slash (except root).
    let mut clean = String::with_capacity(raw_path.len());
    let mut prev_slash = false;
    for ch in raw_path.chars() {
        if ch == '/' {
            if !prev_slash {
                clean.push(ch);
            }
            prev_slash = true;
        } else {
            clean.push(ch);
            prev_slash = false;
        }
    }
    while clean.len() > 1 && clean.ends_with('/') {
        clean.pop();
    }

    if clean == "/" || clean.len() < 2 {
        return None;
    }

    // Reject paths with whitespace or non-URL characters (except `{}` and `:` for params).
    if !clean.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | '{' | '}' | ':')
    }) {
        return None;
    }

    // Reject static asset extensions (note: allow `.json` endpoints such as `/_next/data/.../*.json` or `/items.json`).
    let lower = clean.to_ascii_lowercase();
    if STATIC_ASSET_EXTS.iter().any(|ext| lower.ends_with(ext)) {
        return None;
    }

    // Reject obvious static asset / bundler / source-map / icon directories, Next.js internal keys,
    // and third-party analytics endpoints (such as Plausible `/api/event`).
    if lower.starts_with("/_app/")
        || lower.starts_with("/_next/static/")
        || lower.starts_with("/_next/image")
        || lower.starts_with("/_next/development/")
        || lower.starts_with("/_nuxt/")
        || lower.starts_with("/_assets/")
        || lower.starts_with("/static/")
        || lower.starts_with("/assets/")
        || lower.starts_with("/public/")
        || lower.starts_with("/fonts/")
        || lower.starts_with("/images/")
        || lower.starts_with("/img/")
        || lower.starts_with("/css/")
        || lower.starts_with("/js/")
        || lower.starts_with("/node_modules/")
        || matches!(
            lower.as_str(),
            "/_next"
                | "/_head"
                | "/_error"
                | "/_document"
                | "/_app"
                | "/_not-found"
                | "/_global-error"
                | "/api/event"
        )
    {
        return None;
    }

    // Reject bare prefix-only paths like `/api` or `/api/v1` with no resource segment
    // unless it is `/graphql`, and bare `/_next/data/{buildId}` with no data route.
    if matches!(
        lower.as_str(),
        "/api" | "/api/v1" | "/api/v2" | "/api/v3" | "/v1" | "/v2" | "/v3" | "/_next/data"
    ) {
        return None;
    }
    if lower.starts_with("/_next/data/") {
        let seg_count = lower.split('/').filter(|s| !s.is_empty()).count();
        if seg_count <= 3 && lower.ends_with('}') {
            return None;
        }
    }

    // Normalize `:param` segments into `{param}`, ensure balanced braces, and replace
    // 1-letter minified parameter names (`{e}`, `{t}`, `{n}`) with semantic `{<parent>_id}`.
    let mut normalized_segments = Vec::new();
    for seg in clean.split('/').filter(|s| !s.is_empty()) {
        if let Some(colon_param) = seg.strip_prefix(':')
            && !colon_param.is_empty()
            && colon_param
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            let param_name = if colon_param.len() == 1
                && colon_param.chars().all(|c| c.is_ascii_alphabetic())
            {
                semantic_param_name_for_minified(&normalized_segments)
            } else {
                colon_param.to_string()
            };
            normalized_segments.push(format!("{{{param_name}}}"));
        } else if seg.contains('{') || seg.contains('}') {
            // Must be a clean single `{param}` segment; reject malformed partial brace templates.
            if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                && !inner.is_empty()
                && !inner.contains('{')
                && !inner.contains('}')
            {
                let clean_param: String = inner
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .collect();
                if clean_param.is_empty() {
                    return None;
                }
                let param_name = if clean_param.len() == 1
                    && clean_param.chars().all(|c| c.is_ascii_alphabetic())
                {
                    semantic_param_name_for_minified(&normalized_segments)
                } else {
                    clean_param
                };
                normalized_segments.push(format!("{{{param_name}}}"));
            } else {
                return None;
            }
        } else {
            normalized_segments.push(seg.to_string());
        }
    }

    if normalized_segments.is_empty() {
        return None;
    }

    // Require at least one static (non-parameter) segment so we don't synthesize `/{a}/{b}`.
    if !normalized_segments.iter().any(|s| !s.starts_with('{')) {
        return None;
    }

    let final_path = format!("/{}", normalized_segments.join("/"));
    Some((origin_opt, final_path))
}

/// Reserved top-level command names generated by `compile_target_to_clispec` that
/// discovered endpoints must never collide with.
const RESERVED_COMMAND_ROOTS: &[&str] = &["schema", "doctor", "completions", "auth"];

/// Global or capability flags reserved by `clispec` v0.3 / generated clap CLIs.
const RESERVED_FLAGS: &[&str] = &[
    "--output",
    "--json",
    "--quiet",
    "--no-input",
    "--read-only",
    "--help",
    "--version",
    "--limit",
    "--offset",
    "--cursor",
    "--fields",
    "--yes",
    "--idempotency-key",
    "--profile",
];

fn sanitize_web_command_path(method: &str, path_template: &str) -> String {
    let raw = derive_command_path(method, path_template);
    let (raw_resource, raw_verb) = match raw.rsplit_once(' ') {
        Some((r, v)) => (r, v),
        None => (raw.as_str(), "call"),
    };

    let mut resource = String::new();
    let mut prev_dash = true;
    for ch in raw_resource.chars() {
        if ch.is_ascii_alphanumeric() {
            resource.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            resource.push('-');
            prev_dash = true;
        }
    }
    while resource.ends_with('-') {
        resource.pop();
    }
    if resource.is_empty() || resource.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        resource = if resource.is_empty() {
            "resource".to_string()
        } else {
            format!("api-{resource}")
        };
    }
    if RESERVED_COMMAND_ROOTS.contains(&resource.as_str()) {
        resource = format!("api-{resource}");
    }

    let mut verb = String::new();
    for ch in raw_verb.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            verb.push(ch.to_ascii_lowercase());
        }
    }
    if verb.is_empty() {
        verb = "call".to_string();
    }

    format!("{resource} {verb}")
}

fn extract_web_path_params(path_template: &str) -> Vec<ParamSpec> {
    let mut params = Vec::new();
    let mut seen_flags = BTreeSet::new();
    for seg in path_template.split('/') {
        if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let mut flag = to_kebab_flag(inner);
            if RESERVED_FLAGS.contains(&flag.as_str()) {
                flag = format!("--param-{}", flag.trim_start_matches('-'));
            }
            if !seen_flags.insert(flag.clone()) {
                let mut idx = 2usize;
                loop {
                    let alt = format!("{flag}-{idx}");
                    if seen_flags.insert(alt.clone()) {
                        flag = alt;
                        break;
                    }
                    idx += 1;
                }
            }
            params.push(ParamSpec {
                name: inner.to_string(),
                cli_flag: flag,
                location: ParamLocation::Path,
                param_type: "string".to_string(),
                required: true,
                description: Some(format!("Path parameter '{inner}'")),
            });
        }
    }
    params
}

/// Synthesizes a canonical [`SynthesisBundle`] from a live web URL using [`CurlWebFetcher`].
pub fn synthesize_from_web_url(
    cli_name: &str,
    entry_url: &str,
    opts: &WebFrontendOptions,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    synthesize_from_web_url_with(cli_name, entry_url, opts, policy, &CurlWebFetcher)
}

/// Synthesizes a canonical [`SynthesisBundle`] from a web URL using a custom [`WebFetcher`].
pub fn synthesize_from_web_url_with<F: WebFetcher>(
    cli_name: &str,
    entry_url: &str,
    opts: &WebFrontendOptions,
    policy: PolicyMode,
    fetcher: &F,
) -> Result<SynthesisBundle, ToolError> {
    let report = inspect_web_frontend_with(entry_url, opts, fetcher)?;

    if report.endpoints.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "no frontend API endpoints discovered from '{entry_url}' across {} bundle(s)",
                report.bundles_fetched.len()
            ),
        )
        .with_hint(
            "The site may be purely server-rendered HTML or load scripts dynamically; supply an authorized HAR 1.2 capture or OpenAPI spec instead",
        ));
    }

    let parsed_entry = url::Url::parse(entry_url).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid web URL '{entry_url}': {e}"),
        )
    })?;
    let entry_origin = parsed_entry.origin().ascii_serialization();
    let entry_host = parsed_entry.host_str().unwrap_or_default().to_ascii_lowercase();
    let (base_url, extra_origins) = select_preferred_base_url(
        &entry_origin,
        &entry_host,
        &report.api_origins,
        &report.endpoints,
    );
    let parsed_base = url::Url::parse(&base_url).unwrap_or_else(|_| parsed_entry.clone());

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();
    let mut scrubbed_exchanges = Vec::new();
    let mut redactor = Redactor::new();
    let mut probes_performed = 0usize;

    for cand in &report.endpoints {
        let method = cand.method.clone();
        let path_template = cand.path.clone();
        let command_path = sanitize_web_command_path(&method, &path_template);
        let has_id_param = path_template.contains('{');
        let effects = match method.as_str() {
            "GET" | "HEAD" | "OPTIONS" => Effects::ReadOnly,
            "PUT" | "DELETE" => Effects::Idempotent,
            _ => Effects::NonIdempotent,
        };
        let destructive = method == "DELETE";
        let mut params = extract_web_path_params(&path_template);
        let mut output_fields = Vec::new();
        let mut cardinality = Cardinality::Single;
        let mut pagination = None;
        let mut confidence = Confidence::Medium;
        let mut coverage = CoverageSummary::default();

        // Optional safe read-only GET probing for parameter-free endpoints against the preferred base URL.
        if opts.probe_get
            && method == "GET"
            && !has_id_param
            && probes_performed < opts.max_probes
            && let Ok(probe_url) = parsed_base.join(&path_template)
        {
            probes_performed += 1;
            if let Ok(resp) = fetcher.fetch(
                probe_url.as_str(),
                Some("application/json"),
                opts.max_bundle_bytes.min(1024 * 1024),
                opts.timeout_secs,
            ) && (200..300).contains(&resp.status)
                && let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&resp.body)
            {
                let mut resp_headers = Vec::new();
                if let Some(ct) = &resp.content_type {
                    resp_headers.push(OrderedHeader {
                        name: "content-type".to_string(),
                        value: ct.clone(),
                    });
                } else {
                    resp_headers.push(OrderedHeader {
                        name: "content-type".to_string(),
                        value: "application/json".to_string(),
                    });
                }

                let mut exchange = WireExchange {
                    id: format!("probe_{probes_performed:03}"),
                    evidence_id: None,
                    captured_at: None,
                    request: WireRequest {
                        method: "GET".to_string(),
                        url: probe_url.to_string(),
                        protocol: TransportProtocol::Http11,
                        headers: vec![OrderedHeader {
                            name: "accept".to_string(),
                            value: "application/json".to_string(),
                        }],
                        content_encoding: ContentEncoding::Identity,
                        body: WireBody::Empty,
                    },
                    response: WireResponse {
                        status: resp.status,
                        protocol: TransportProtocol::Http11,
                        headers: resp_headers,
                        content_encoding: ContentEncoding::Identity,
                        body: WireBody::Json {
                            value: json_val,
                            raw: Some(resp.body.clone()),
                        },
                        stream_frames: Vec::new(),
                    },
                    redactions: Vec::new(),
                    volatile_pointers: Vec::new(),
                };
                redactor.scrub_exchange(&mut exchange);

                let group = [&exchange];
                output_fields = infer_output_fields(&group);
                let (inferred_card, inferred_pag) =
                    infer_cardinality_and_pagination(&method, has_id_param, &group);
                cardinality = inferred_card;
                pagination = inferred_pag;
                if cardinality == Cardinality::Single && output_fields.len() > 10 {
                    output_fields.truncate(10);
                }
                if let Some(pag) = &pagination {
                    let mut existing_flags: BTreeSet<String> =
                        params.iter().map(|p| p.cli_flag.clone()).collect();
                    for flag_opt in [&pag.limit_arg, &pag.cursor_arg, &pag.offset_arg] {
                        if let Some(flag) = flag_opt
                            && existing_flags.insert(flag.clone())
                        {
                            let name = flag.trim_start_matches('-').replace('-', "_");
                            let ptype = if flag == "--cursor" {
                                "string"
                            } else {
                                "integer"
                            };
                            params.push(ParamSpec {
                                name,
                                cli_flag: flag.clone(),
                                location: ParamLocation::Query,
                                param_type: ptype.to_string(),
                                required: false,
                                description: Some("Pagination parameter".to_string()),
                            });
                        }
                    }
                }
                confidence = Confidence::Verified;
                coverage = CoverageSummary {
                    observed_requests: 1,
                    distinct_status_codes: vec![resp.status],
                    notes: vec!["Verified via read-only GET probe".to_string()],
                };
                scrubbed_exchanges.push(exchange);
            }
        }

        let mut rec = EvidenceRecord::new(
            SourceKind::JsBundleAst,
            format!("{base_url}#{method}:{path_template}"),
            format!("{method} {path_template} -> {command_path}"),
            confidence,
            serde_json::json!({
                "method": method,
                "path_template": path_template,
                "command_path": command_path,
                "call_site": cand.call_site,
            }),
        );
        rec.coverage = coverage;
        let ev_id = ledger.insert(rec);

        endpoints.push(EndpointSpec {
            command_path: command_path.clone(),
            description: format!("{} {}", describe_verb(&command_path), path_template),
            method,
            path_template,
            effects,
            output_kind: OutputKind::Data,
            cardinality: Some(cardinality),
            pagination,
            destructive,
            idempotency_header: None,
            static_headers: Vec::new(),
            params,
            output_fields,
            media_type: None,
            evidence_ids: vec![ev_id],
        });
    }

    // Synthesize named GraphQL operation subcommands (capped deterministically at 12) when
    // a `/graphql` endpoint and GraphQL `query`/`mutation` definitions are both present.
    if let Some(gql_ep) = report
        .endpoints
        .iter()
        .find(|e| e.path == "/graphql" || e.path.ends_with("/graphql"))
        && !report.graphql_operations.is_empty()
    {
        for op in report.graphql_operations.iter().take(12) {
            let op_slug = sanitize_graphql_op_slug(&op.name);
            if op_slug.is_empty() {
                continue;
            }
            let command_path = format!("graphql {op_slug}");
            let effects = if op.kind == "query" {
                Effects::ReadOnly
            } else {
                Effects::NonIdempotent
            };
            let rec = EvidenceRecord::new(
                SourceKind::JsBundleAst,
                format!("{base_url}#GRAPHQL:{}:{}", op.kind, op.name),
                format!("GraphQL {} {} via {} -> {command_path}", op.kind, op.name, gql_ep.path),
                Confidence::Medium,
                serde_json::json!({
                    "method": "POST",
                    "path_template": gql_ep.path,
                    "command_path": command_path,
                    "graphql_kind": op.kind,
                    "graphql_operation": op.name,
                }),
            );
            let ev_id = ledger.insert(rec);
            endpoints.push(EndpointSpec {
                command_path,
                description: format!("GraphQL {} {} via {}", op.kind, op.name, gql_ep.path),
                method: "POST".to_string(),
                path_template: gql_ep.path.clone(),
                effects,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive: false,
                idempotency_header: None,
                static_headers: Vec::new(),
                params: Vec::new(),
                output_fields: Vec::new(),
                media_type: Some("application/json".to_string()),
                evidence_ids: vec![ev_id],
            });
        }
    }

    deduplicate_command_paths(&mut endpoints);

    let mut unknowns = Vec::new();
    if scrubbed_exchanges.is_empty() {
        unknowns.push(ResidualUnknown {
            id: "unk_web_frontend_wire_capture".to_string(),
            kind: "runtime_wire_capture".to_string(),
            question: "Frontend JS bundle discovery identified candidate API endpoints without live wire cassettes.".to_string(),
            suggested_action: "Re-run with --probe-get for safe read-only GET schema capture or supply an authorized HAR 1.2 recording.".to_string(),
            resolved: false,
        });
    }

    let env_prefix = cli_name.to_ascii_uppercase().replace('-', "_");
    let auth = match report.auth_detected {
        AuthFlow::BearerToken { refresh_url, .. } => AuthFlow::BearerToken {
            env_var: format!("{env_prefix}_TOKEN"),
            refresh_url,
        },
        other => other,
    };

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!("Web frontend-discovered CLI for {base_url}"),
            kind: TargetKind::Web,
            policy,
            base_url,
            extra_origins,
            auth,
            endpoints,
            unknowns,
        },
        scrubbed_exchanges,
        ledger,
    })
}

/// Prefers a dedicated first-party `api.<domain>` (or `graphql.<domain>` / `*-api.<domain>`)
/// origin as `base_url` when discovered endpoints predominantly target versioned API routes
/// (`/v1/...`, `/v2/...`, `/v3/...`), `/graphql`, or cross-origin API URLs.
fn select_preferred_base_url(
    entry_origin: &str,
    entry_host: &str,
    api_origins: &[String],
    endpoints: &[JsEndpointCandidate],
) -> (String, Vec<String>) {
    let base_dom = registrable_domain(entry_host);
    let mut dedicated_api: Option<String> = None;
    let mut dedicated_gql: Option<String> = None;

    if let Some(dom) = &base_dom {
        let exact_api = format!("api.{dom}");
        let exact_gql = format!("graphql.{dom}");
        for origin in api_origins {
            if origin == entry_origin || !is_valid_api_origin(origin) {
                continue;
            }
            if let Ok(parsed) = url::Url::parse(origin)
                && let Some(host) = parsed.host_str()
            {
                let lower = host.to_ascii_lowercase();
                if lower == exact_api
                    || (dedicated_api.is_none()
                        && lower.ends_with(&format!(".{dom}"))
                        && (lower.starts_with("api.") || lower.contains("-api.")))
                {
                    dedicated_api = Some(origin.clone());
                } else if lower == exact_gql {
                    dedicated_gql = Some(origin.clone());
                }
            }
        }
    }

    let total = endpoints.len();
    let api_host_signal_count = endpoints
        .iter()
        .filter(|e| {
            e.path.starts_with("/v1/")
                || e.path.starts_with("/v2/")
                || e.path.starts_with("/v3/")
                || e.call_site.ends_with(":cross_origin_api")
                || e.call_site == "cross_origin_api"
        })
        .count();
    let gql_only = total > 0 && endpoints.iter().all(|e| e.path.ends_with("/graphql"));

    let chosen_base = if let Some(api_orig) = dedicated_api
        && total > 0
        && api_host_signal_count * 2 >= total
    {
        api_orig
    } else if let Some(gql_orig) = dedicated_gql
        && gql_only
    {
        gql_orig
    } else {
        entry_origin.to_string()
    };

    let mut extra_set = BTreeSet::new();
    for origin in api_origins {
        if origin != &chosen_base && is_valid_api_origin(origin) {
            extra_set.insert(origin.clone());
        }
    }
    if entry_origin != chosen_base && is_valid_api_origin(entry_origin) {
        extra_set.insert(entry_origin.to_string());
    }

    (chosen_base, extra_set.into_iter().collect())
}

fn sanitize_graphql_op_slug(op_name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = true;
    for (idx, ch) in op_name.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && !prev_dash {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("op-{out}")
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cli_anything_ir::{compile_target_to_clispec, validate_clispec};

    struct MockWebFetcher {
        responses: BTreeMap<String, Result<WebResponse, ToolError>>,
    }

    impl MockWebFetcher {
        fn new() -> Self {
            Self {
                responses: BTreeMap::new(),
            }
        }

        fn insert_ok(&mut self, url: &str, content_type: &str, body: &str) {
            self.responses.insert(
                url.to_string(),
                Ok(WebResponse {
                    url: url.to_string(),
                    status: 200,
                    content_type: Some(content_type.to_string()),
                    body: body.to_string(),
                }),
            );
        }

        fn insert_status(&mut self, url: &str, status: u16, content_type: &str, body: &str) {
            self.responses.insert(
                url.to_string(),
                Ok(WebResponse {
                    url: url.to_string(),
                    status,
                    content_type: Some(content_type.to_string()),
                    body: body.to_string(),
                }),
            );
        }
    }

    impl WebFetcher for MockWebFetcher {
        fn fetch(
            &self,
            url: &str,
            _accept: Option<&str>,
            _max_bytes: usize,
            _timeout_secs: u64,
        ) -> Result<WebResponse, ToolError> {
            match self.responses.get(url) {
                Some(Ok(resp)) => {
                    check_bot_challenge_with_ctype(
                        url,
                        resp.status,
                        resp.content_type.as_deref(),
                        &resp.body,
                    )?;
                    Ok(resp.clone())
                }
                Some(Err(err)) => Err(err.clone()),
                None => Err(ToolError::new(
                    ErrorKind::NotFound,
                    format!("mock URL not found: {url}"),
                )),
            }
        }
    }

    #[test]
    fn extract_script_urls_resolves_filters_trackers_and_sorts() {
        let html = r#"<!doctype html>
<html>
<head>
  <link href="/_app/immutable/entry/start.js" rel="modulepreload">
  <link rel="modulepreload" href="/_app/immutable/chunks/api.js">
  <script src="https://www.googletagmanager.com/gtag/js?id=G-123"></script>
  <script src="https://static.cloudflareinsights.com/beacon.min.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/lodash/lodash.min.js"></script>
  <script src="/static/app.bundle.js"></script>
  <script src="/static/app.bundle.js"></script>
  <script src="https://app.acme.test/assets/main.js"></script>
</head>
</html>"#;

        let urls = extract_script_urls("https://app.acme.test/dashboard", html);
        assert_eq!(
            urls,
            vec![
                "https://app.acme.test/_app/immutable/chunks/api.js".to_string(),
                "https://app.acme.test/_app/immutable/entry/start.js".to_string(),
                "https://app.acme.test/assets/main.js".to_string(),
                "https://app.acme.test/static/app.bundle.js".to_string(),
            ]
        );
    }

    #[test]
    fn inspect_and_synthesize_with_probe_get_scores_100_and_is_byte_deterministic() {
        let html = r#"<!doctype html>
<html>
<head>
  <script id="__NEXT_DATA__" type="application/json">{"buildId":"b12345","props":{"endpoint":"/api/v1/health"}}</script>
  <script src="/assets/app.min.js"></script>
</head>
<body></body>
</html>"#;

        let minified_js = r#"
const a=()=>fetch("/api/v1/crates");
const b=(n)=>fetch(`/api/v1/crates/${encodeURIComponent(n)}/versions`);
const c=(id)=>fetch("/api/v1/users/"+id+"/profile",{method:"POST"});
const d=()=>{const x=new XMLHttpRequest();x.open("GET","/api/v1/summary");x.send();};
const noise="http://www.w3.org/2000/svg";
const asset="/static/logo.png";
const cross="https://api.acme.test/v1/status";
"#;

        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok("https://acme.test/", "text/html", html);
        fetcher.insert_ok(
            "https://acme.test/assets/app.min.js",
            "application/javascript",
            minified_js,
        );
        fetcher.insert_ok(
            "https://acme.test/api/v1/crates",
            "application/json",
            r#"{"items":[{"name":"serde","downloads":9999}],"next_cursor":"c2"}"#,
        );
        fetcher.insert_ok(
            "https://acme.test/api/v1/summary",
            "application/json",
            r#"{"num_crates":150000,"num_downloads":42000000}"#,
        );
        fetcher.insert_ok(
            "https://acme.test/api/v1/health",
            "application/json",
            r#"{"ok":true}"#,
        );

        let opts = WebFrontendOptions {
            probe_get: true,
            max_probes: 6,
            ..WebFrontendOptions::default()
        };

        let bundle_a = synthesize_from_web_url_with(
            "acme-cli",
            "https://acme.test/",
            &opts,
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();
        let bundle_b = synthesize_from_web_url_with(
            "acme-cli",
            "https://acme.test/",
            &opts,
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();

        // Two-tree byte determinism on TargetSpec, clispec, and ledger JSONL.
        assert_eq!(
            serde_json::to_string_pretty(&bundle_a.target).unwrap(),
            serde_json::to_string_pretty(&bundle_b.target).unwrap()
        );
        assert_eq!(
            bundle_a.ledger.to_jsonl().unwrap(),
            bundle_b.ledger.to_jsonl().unwrap()
        );

        // Must discover endpoints from AST + minified fallback + hydration, and filter out noise.
        let paths: Vec<&str> = bundle_a
            .target
            .endpoints
            .iter()
            .map(|e| e.path_template.as_str())
            .collect();
        assert!(paths.contains(&"/api/v1/crates"), "paths={paths:?}");
        assert!(paths.contains(&"/api/v1/crates/{crate_id}/versions"), "paths={paths:?}");
        assert!(paths.contains(&"/api/v1/users/{id}/profile"), "paths={paths:?}");
        assert!(paths.contains(&"/api/v1/summary"), "paths={paths:?}");
        assert!(paths.contains(&"/api/v1/health"), "paths={paths:?}");
        assert!(!paths.iter().any(|p| p.contains("svg") || p.contains("logo.png")));

        // Probe-get captured scrubbed exchanges and inferred output fields + cursor pagination!
        assert!(bundle_a.scrubbed_exchanges.len() >= 2);
        let crates_ep = bundle_a
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/api/v1/crates")
            .unwrap();
        assert_eq!(crates_ep.cardinality, Some(Cardinality::Unbounded));
        assert!(crates_ep.pagination.is_some());
        assert!(crates_ep.output_fields.iter().any(|f| f.name == "name"));

        // Compiled clispec v0.3 must score 100/100 (0 errors, 0 warnings)!
        let clispec = compile_target_to_clispec(&bundle_a.target);
        let report = validate_clispec(&clispec);
        assert!(
            report.valid && report.score == 100 && report.warning_count == 0,
            "clispec findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn bot_challenge_and_403_return_bot_challenge_required() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_status(
            "https://blocked.test/",
            403,
            "text/html",
            "<html><title>Forbidden</title></html>",
        );
        let err = inspect_web_frontend_with(
            "https://blocked.test/",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::BotChallengeRequired);

        let mut cf_fetcher = MockWebFetcher::new();
        cf_fetcher.insert_ok(
            "https://cf.test/",
            "text/html",
            "<html><title>Just a moment...</title><div id='cf-browser-verification'></div></html>",
        );
        let cf_err = inspect_web_frontend_with(
            "https://cf.test/",
            &WebFrontendOptions::default(),
            &cf_fetcher,
        )
        .unwrap_err();
        assert_eq!(cf_err.kind, ErrorKind::BotChallengeRequired);
    }

    #[test]
    fn turbopack_indirect_helpers_baseurl_consts_and_preload_scripts_are_deterministic() {
        let mut fetcher = MockWebFetcher::new();
        // Include >12 scripts plus a <link rel="preload" as="script"> chunk to verify default max_bundles
        // does not silently drop late-alphabetical Next.js/Turbopack application chunks.
        let mut html = String::from("<html><head>");
        for idx in 0..14 {
            html.push_str(&format!(
                r#"<script src="/_next/static/chunks/{idx:02}_vendor.js"></script>"#
            ));
            fetcher.insert_ok(
                &format!("https://app.test/_next/static/chunks/{idx:02}_vendor.js"),
                "application/javascript",
                "console.log('vendor');",
            );
        }
        html.push_str(
            r#"<link rel="preload" as="script" href="/_next/static/chunks/zz_api_client.js"/></head><body></body></html>"#,
        );
        fetcher.insert_ok("https://app.test/", "text/html", &html);

        let api_chunk = r#"
            const API_BASE = "/api/v2";
            const client = axios.create({ baseURL: "/api/v2" });
            async function createExercise(t) { return await (0, o.postEndpoint)("/api/v2/exercises", t); }
            async function updateExercise(t, e) { return await (0, o.patchEndpoint)(`/api/v2/exercises/${t}`, e); }
            async function removeExercise(t) { return await (0, o.deleteEndpoint)(`/api/v2/exercises/${t}`); }
            async function listEquipment() { return await (0, o.getCachedEndpoint)("/api/v2/equipment-types", "eq", 86400); }
            async function getProfile() { return await fetch(`${API_BASE}/profile`); }
            async function listLogs() { return await client.get("/logs"); }
            const routerCache = new Map();
            routerCache.get("/_head");
            routerCache.get("/_next");
        "#;
        fetcher.insert_ok(
            "https://app.test/_next/static/chunks/zz_api_client.js",
            "application/javascript",
            api_chunk,
        );

        let report = inspect_web_frontend_with(
            "https://app.test/",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap();

        let pairs: BTreeSet<(String, String)> = report
            .endpoints
            .iter()
            .map(|e| (e.method.clone(), e.path.clone()))
            .collect();

        assert!(pairs.contains(&("POST".to_string(), "/api/v2/exercises".to_string())));
        assert!(pairs.contains(&("PATCH".to_string(), "/api/v2/exercises/{exercise_id}".to_string())));
        assert!(pairs.contains(&("DELETE".to_string(), "/api/v2/exercises/{exercise_id}".to_string())));
        assert!(pairs.contains(&("GET".to_string(), "/api/v2/equipment-types".to_string())));
        assert!(pairs.contains(&("GET".to_string(), "/api/v2/profile".to_string())));
        assert!(pairs.contains(&("GET".to_string(), "/api/v2/logs".to_string())));

        // AST-resolved write-only paths must NOT be polluted by phantom fallback `GET`s.
        assert!(!pairs.contains(&("GET".to_string(), "/api/v2/exercises".to_string())));
        assert!(!pairs.contains(&("GET".to_string(), "/api/v2/exercises/{exercise_id}".to_string())));
        // Next.js internal framework keys must be filtered out.
        assert!(!pairs.iter().any(|(_, p)| p == "/_head" || p == "/_next"));
    }

    #[test]
    fn vite_nuxt_one_hop_dynamic_chunks_and_noise_filtering_are_deterministic() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://spa.test/",
            "text/html",
            r#"<!doctype html><html><head>
                <script type="module" src="/_app/immutable/entry/app.abc.js"></script>
            </head><body></body></html>"#,
        );
        fetcher.insert_ok(
            "https://spa.test/_app/immutable/entry/app.abc.js",
            "application/javascript",
            r#"
                const loadA = () => import("../nodes/1.crates.js");
                const loadB = () => import(`../nodes/2.users.js`);
                const nuxtRef = "/_nuxt/search.chunk.js";
                const ns = new Map();
                ns.get("http://www.w3.org/2000/svg");
                ns.delete("http://www.w3.org/1998/Math/MathML");
                const router = new Set();
                router.delete("/_not-found");
                fetch("/_global-error");
                fetch("/_next/data/{buildId}");
            "#,
        );
        fetcher.insert_ok(
            "https://spa.test/_app/immutable/nodes/1.crates.js",
            "application/javascript",
            r#"export const listCrates = () => fetch("/api/v1/crates");"#,
        );
        fetcher.insert_ok(
            "https://spa.test/_app/immutable/nodes/2.users.js",
            "application/javascript",
            r#"export const getUser = (id) => fetch(`/api/v1/users/${id}`);"#,
        );
        fetcher.insert_ok(
            "https://spa.test/_nuxt/search.chunk.js",
            "application/javascript",
            r#"export const search = () => fetch("/api/v1/search");"#,
        );

        let report_a = inspect_web_frontend_with(
            "https://spa.test/",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap();
        let report_b = inspect_web_frontend_with(
            "https://spa.test/",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap();
        assert_eq!(report_a, report_b);

        // Must have followed all 3 1-hop chunks deterministically.
        assert_eq!(report_a.bundles_fetched.len(), 4);
        let paths: BTreeSet<&str> = report_a.endpoints.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains("/api/v1/crates"), "paths={paths:?}");
        assert!(paths.contains("/api/v1/users/{id}"), "paths={paths:?}");
        assert!(paths.contains("/api/v1/search"), "paths={paths:?}");

        // Must reject w3.org SVG/MathML namespaces and Next.js internal noise routes.
        assert!(!paths.iter().any(|p| p.contains("svg") || p.contains("MathML")));
        assert!(!paths.contains("/_not-found"));
        assert!(!paths.contains("/_global-error"));
        assert!(!paths.iter().any(|p| p.starts_with("/_next/data")));
    }

    #[test]
    fn dedicated_api_origin_preference_and_structural_param_dedup() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://modrinth.test/",
            "text/html",
            r#"<!doctype html><html><head>
                <script id="__NUXT_DATA__" type="application/json">["https://api.modrinth.test/v2/"]</script>
                <script type="module" src="/_assets/entry.js"></script>
            </head><body></body></html>"#,
        );
        fetcher.insert_ok(
            "https://modrinth.test/_assets/entry.js",
            "application/javascript",
            r#"
                const a = () => fetch("/v2/tag/category");
                const b = (id) => fetch(`https://api.modrinth.test/v2/project/${id}`);
                const c1 = (C4) => fetch(`/v3/collection/${C4}`);
                const c2 = (collection_id) => fetch(`/v3/collection/${collection_id}`);
                const d = () => fetch("/v2/versions");
            "#,
        );
        fetcher.insert_ok(
            "https://api.modrinth.test/v2/tag/category",
            "application/json",
            r#"[{"name":"adventure","project_type":"mod"}]"#,
        );

        let opts = WebFrontendOptions {
            probe_get: true,
            max_probes: 4,
            ..WebFrontendOptions::default()
        };
        let bundle = synthesize_from_web_url_with(
            "modrinth-cli",
            "https://modrinth.test/",
            &opts,
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();

        // Must prefer dedicated `https://api.modrinth.test` as base_url and keep entry origin in extra_origins.
        assert_eq!(bundle.target.base_url, "https://api.modrinth.test");
        assert!(bundle.target.extra_origins.contains(&"https://modrinth.test".to_string()));

        // Must probe against `https://api.modrinth.test/v2/tag/category` and capture cassette.
        assert_eq!(bundle.scrubbed_exchanges.len(), 1);
        assert_eq!(
            bundle.scrubbed_exchanges[0].request.url,
            "https://api.modrinth.test/v2/tag/category"
        );

        // Must preserve parameterized absolute URL and deduplicate `{C4}` vs `{collection_id}` preferring descriptive name.
        let paths: Vec<&str> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| e.path_template.as_str())
            .collect();
        assert!(paths.contains(&"/v2/project/{id}"), "paths={paths:?}");
        assert!(paths.contains(&"/v3/collection/{collection_id}"), "paths={paths:?}");
        assert!(!paths.contains(&"/v3/collection/{C4}"), "paths={paths:?}");

        let clispec = compile_target_to_clispec(&bundle.target);
        let report = validate_clispec(&clispec);
        assert!(
            report.valid && report.score == 100 && report.warning_count == 0,
            "clispec findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn graphql_operations_in_js_bundles_synthesize_valid_100_clispec() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://gqlapp.test/",
            "text/html",
            r#"<!doctype html><html><head><script src="/assets/app.js"></script></head><body></body></html>"#,
        );
        fetcher.insert_ok(
            "https://gqlapp.test/assets/app.js",
            "application/javascript",
            r#"
                const Q = gql`query GetViewer($id: ID!) { viewer(id: $id) { id name } }`;
                const M = graphql`mutation CreateCollective($name: String!) { createCollective(name: $name) { slug } }`;
                export const run = (body) => fetch("/graphql", { method: "POST", body });
            "#,
        );

        let bundle = synthesize_from_web_url_with(
            "gqlapp-cli",
            "https://gqlapp.test/",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();

        let cmds: BTreeSet<&str> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| e.command_path.as_str())
            .collect();
        assert!(cmds.contains("graphql get-viewer"), "cmds={cmds:?}");
        assert!(cmds.contains("graphql create-collective"), "cmds={cmds:?}");

        let viewer_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "graphql get-viewer")
            .unwrap();
        assert_eq!(viewer_ep.effects, Effects::ReadOnly);

        let create_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "graphql create-collective")
            .unwrap();
        assert_eq!(create_ep.effects, Effects::NonIdempotent);

        let clispec = compile_target_to_clispec(&bundle.target);
        let report = validate_clispec(&clispec);
        assert!(
            report.valid && report.score == 100 && report.warning_count == 0,
            "clispec findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn http_200_js_bundle_mentioning_captcha_does_not_trigger_bot_challenge() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://hf.test/",
            "text/html",
            r#"<!doctype html><html><head>
                <script type="module" src="/front/build/AdminConfig-Bdof528G.js"></script>
                <script type="module" src="/front/build/details-page.mjs"></script>
            </head><body></body></html>"#,
        );
        // Simulate HTTP 200 JS bundles mentioning captcha / turnstile / verify you are human
        // even with unusual or missing Content-Type headers.
        fetcher.insert_ok(
            "https://hf.test/front/build/AdminConfig-Bdof528G.js",
            "text/javascript",
            r#"const cfg = { captcha: "g-recaptcha", msg: "verify you are human" }; export const list = () => fetch("/api/v1/models");"#,
        );
        fetcher.responses.insert(
            "https://hf.test/front/build/details-page.mjs".to_string(),
            Ok(WebResponse {
                url: "https://hf.test/front/build/details-page.mjs".to_string(),
                status: 200,
                content_type: None,
                body: r#"const turnstile = "cf-turnstile"; export const getItem = () => fetch("/api/v1/datasets");"#.to_string(),
            }),
        );

        let report = inspect_web_frontend_with(
            "https://hf.test/",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap();
        let paths: BTreeSet<&str> = report.endpoints.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains("/api/v1/models"), "paths={paths:?}");
        assert!(paths.contains("/api/v1/datasets"), "paths={paths:?}");
    }

    #[test]
    fn templated_origins_are_rejected_from_api_and_extra_origins() {
        assert!(!is_valid_api_origin("https://{endpoint}"));
        assert!(!is_valid_api_origin("https://${host}"));
        assert!(!is_valid_api_origin("https://api.example.com "));
        assert!(!is_valid_api_origin("https://%7Bendpoint%7D"));
        assert!(is_valid_api_origin("https://api.tvmaze.test"));

        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://www.tvmaze.test/",
            "text/html",
            r#"<!doctype html><html><head><script src="/app.js"></script></head><body></body></html>"#,
        );
        fetcher.insert_ok(
            "https://www.tvmaze.test/app.js",
            "application/javascript",
            r#"
                const bad = (endpoint) => fetch(`https://${endpoint}/api/v1/shows`);
                const bad2 = () => fetch("https://{endpoint}/api/v1/episodes");
                const good = () => fetch("https://api.tvmaze.test/v1/shows");
            "#,
        );

        let bundle = synthesize_from_web_url_with(
            "tvmaze-cli",
            "https://www.tvmaze.test/",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();

        assert!(
            !bundle.target.base_url.contains('{') && !bundle.target.base_url.contains('}'),
            "base_url={}",
            bundle.target.base_url
        );
        assert!(
            !bundle
                .target
                .extra_origins
                .iter()
                .any(|o| o.contains('{') || o.contains('}') || o.contains('$')),
            "extra_origins={:?}",
            bundle.target.extra_origins
        );
    }

    #[test]
    fn spa_auth_inference_detects_bearer_and_browser_session_hints() {
        // 1. Explicit Authorization: Bearer in JS bundle -> BearerToken
        let mut bearer_fetcher = MockWebFetcher::new();
        bearer_fetcher.insert_ok(
            "https://bearer.test/",
            "text/html",
            r#"<html><head><script src="/app.js"></script></head></html>"#,
        );
        bearer_fetcher.insert_ok(
            "https://bearer.test/app.js",
            "application/javascript",
            r#"export const me = (tok) => fetch("/api/v1/projects", { headers: { Authorization: `Bearer ${tok}` } });"#,
        );
        let bearer_bundle = synthesize_from_web_url_with(
            "bearer-cli",
            "https://bearer.test/",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &bearer_fetcher,
        )
        .unwrap();
        assert_eq!(
            bearer_bundle.target.auth,
            AuthFlow::BearerToken {
                env_var: "BEARER_CLI_TOKEN".to_string(),
                refresh_url: None,
            }
        );

        // 2. X-CSRF-Token + credentials: "include" + /auth/userinfo -> BrowserSession
        let mut sess_fetcher = MockWebFetcher::new();
        sess_fetcher.insert_ok(
            "https://flathub.test/",
            "text/html",
            r#"<html><head><script src="/app.js"></script></head></html>"#,
        );
        sess_fetcher.insert_ok(
            "https://flathub.test/app.js",
            "application/javascript",
            r#"
                export const info = () => fetch("/auth/userinfo", { credentials: "include", headers: { "X-CSRF-Token": token } });
                export const apps = () => fetch("/api/v2/feed/new");
            "#,
        );
        let sess_bundle = synthesize_from_web_url_with(
            "flathub-cli",
            "https://flathub.test/",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &sess_fetcher,
        )
        .unwrap();
        assert_eq!(
            sess_bundle.target.auth,
            AuthFlow::BrowserSession {
                login_url: "https://flathub.test/auth/userinfo".to_string(),
                cookie_names: vec!["session".to_string()],
                csrf_header: Some("X-CSRF-Token".to_string()),
            }
        );
    }

    #[test]
    fn minified_one_letter_params_rename_semantically_and_plausible_event_filtered() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://dev.test/",
            "text/html",
            r#"<html><head><script src="/app.js"></script></head></html>"#,
        );
        fetcher.insert_ok(
            "https://dev.test/app.js",
            "application/javascript",
            r#"
                export const track = () => fetch("/api/event", { method: "POST" });
                export const pv = (e) => fetch(`/api/page_views/${e}`, { method: "PATCH" });
                export const ent = (e, t) => fetch(`/api/v1/entities/${e}/items/${t}`);
            "#,
        );

        let report = inspect_web_frontend_with(
            "https://dev.test/",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap();
        let paths: BTreeSet<&str> = report.endpoints.iter().map(|e| e.path.as_str()).collect();
        assert!(!paths.contains("/api/event"), "plausible /api/event must be filtered: {paths:?}");
        assert!(paths.contains("/api/page_views/{page_view_id}"), "paths={paths:?}");
        assert!(
            paths.contains("/api/v1/entities/{entity_id}/items/{item_id}"),
            "paths={paths:?}"
        );
    }
}
