//! Live web frontend-to-API discovery and synthesis for websites that do not publish
//! an OpenAPI/Swagger specification.
//!
//! Fetches entry HTML and first-party JavaScript bundles via a mockable [`WebFetcher`]
//! (with [`CurlWebFetcher`] for live HTTP/HTTPS), extracts API endpoints via both
//! `oxc_parser` AST traversal and minified-bundle heuristics, optionally probes
//! read-only parameter-free `GET` endpoints for live JSON schema/cassette inference,
//! and synthesizes a deterministic `clispec` v0.3-conformant [`SynthesisBundle`].

use crate::cdp::{
    HydrationExtraction, SsrPageExtraction, extract_json_api_payload, extract_ssr_page_json,
    extract_web_hydration, infer_listing_detail_template, listing_urls_from_payload,
};
use crate::fuse::fuse_specs;
use crate::html_forms::{
    WELL_KNOWN_OPENAPI_PATHS, extract_git_clone_urls, extract_html_forms, extract_login_page_urls,
    extract_openapi_document_urls, extract_ssh_remotes, html_forms_to_request_shapes,
    looks_like_openapi_document,
};
use crate::js_ast::{JsEndpointCandidate, JsGraphqlOperation, extract_js_graphql_operations};
use crate::js_shapes::{
    FieldShape, FieldType, RequestShape, ShapeCollector, is_password_name, login_constants,
    login_fields, structural_key,
};
use crate::synthesize_from_openapi_with_origin;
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
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Instant;

/// Default cumulative byte budget across all speculative JS bundle fetches (16 MiB).
pub const DEFAULT_MAX_TOTAL_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
/// Default wall-clock crawl duration budget in milliseconds (30 seconds).
pub const DEFAULT_MAX_CRAWL_DURATION_MS: u64 = 30_000;

fn default_max_total_bundle_bytes() -> usize {
    DEFAULT_MAX_TOTAL_BUNDLE_BYTES
}

fn default_max_crawl_duration_ms() -> u64 {
    DEFAULT_MAX_CRAWL_DURATION_MS
}

/// Explicit deterministic crawl budget caps preventing unbounded speculative chunk fetching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebFrontendCrawlConfig {
    pub max_bundles: usize,
    pub max_bundle_bytes: usize,
    #[serde(default = "default_max_total_bundle_bytes")]
    pub max_total_bundle_bytes: usize,
    #[serde(default = "default_max_crawl_duration_ms")]
    pub max_crawl_duration_ms: u64,
}

impl Default for WebFrontendCrawlConfig {
    fn default() -> Self {
        Self {
            max_bundles: 48,
            max_bundle_bytes: 12 * 1024 * 1024,
            max_total_bundle_bytes: DEFAULT_MAX_TOTAL_BUNDLE_BYTES,
            max_crawl_duration_ms: DEFAULT_MAX_CRAWL_DURATION_MS,
        }
    }
}

/// Configuration for live web frontend inspection and optional read-only `GET` probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebFrontendOptions {
    pub max_bundles: usize,
    pub max_bundle_bytes: usize,
    #[serde(default = "default_max_total_bundle_bytes")]
    pub max_total_bundle_bytes: usize,
    #[serde(default = "default_max_crawl_duration_ms")]
    pub max_crawl_duration_ms: u64,
    pub timeout_secs: u64,
    pub probe_get: bool,
    pub max_probes: usize,
    /// Same-origin pages, besides the entry URL, whose scripts are also analyzed.
    #[serde(default)]
    pub extra_pages: Vec<String>,
    /// Path prefixes (`/api/admin`) whose endpoints are left out.
    #[serde(default)]
    pub exclude_paths: Vec<String>,
}

impl Default for WebFrontendOptions {
    fn default() -> Self {
        let crawl = WebFrontendCrawlConfig::default();
        Self {
            max_bundles: crawl.max_bundles,
            max_bundle_bytes: crawl.max_bundle_bytes,
            max_total_bundle_bytes: crawl.max_total_bundle_bytes,
            max_crawl_duration_ms: crawl.max_crawl_duration_ms,
            timeout_secs: 15,
            probe_get: false,
            max_probes: 6,
            extra_pages: Vec::new(),
            exclude_paths: Vec::new(),
        }
    }
}

impl WebFrontendOptions {
    /// Extracts the bounded speculative crawl budget configuration.
    pub fn crawl_config(&self) -> WebFrontendCrawlConfig {
        WebFrontendCrawlConfig {
            max_bundles: self.max_bundles,
            max_bundle_bytes: self.max_bundle_bytes,
            max_total_bundle_bytes: self.max_total_bundle_bytes,
            max_crawl_duration_ms: self.max_crawl_duration_ms,
        }
    }
}

/// Speculative-fetch accounting and responsiveness telemetry for [`WebFrontendReport`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebFrontendCrawlStats {
    /// Total unique canonical candidate script/chunk URLs discovered across entry HTML and 1-hop JS bundles.
    pub bundles_discovered: usize,
    /// Number of candidate bundles successfully fetched (HTTP 2xx).
    pub bundles_fetched: usize,
    /// Number of duplicate candidate URL references eliminated via canonicalization before fetching.
    pub bundles_deduped: usize,
    /// Number of candidate bundles skipped because `max_bundles`, `max_total_bundle_bytes`,
    /// or `max_crawl_duration_ms` was reached.
    pub bundles_skipped_budget: usize,
    /// Cumulative response body bytes fetched across all JS bundles.
    pub total_bundle_bytes: usize,
    /// Number of fetched bundles that yielded at least one valid API endpoint candidate.
    pub useful_bundles: usize,
    /// Wall-clock crawl duration in milliseconds (diagnostic telemetry only; never leaked into
    /// `TargetSpec` or `clispec.v0.3.json`, and excluded from structural equality comparisons).
    pub crawl_elapsed_ms: u64,
}

impl PartialEq for WebFrontendCrawlStats {
    fn eq(&self, other: &Self) -> bool {
        self.bundles_discovered == other.bundles_discovered
            && self.bundles_fetched == other.bundles_fetched
            && self.bundles_deduped == other.bundles_deduped
            && self.bundles_skipped_budget == other.bundles_skipped_budget
            && self.total_bundle_bytes == other.total_bundle_bytes
            && self.useful_bundles == other.useful_bundles
    }
}

impl Eq for WebFrontendCrawlStats {}

impl WebFrontendCrawlStats {
    /// Returns speculative-fetch precision (`useful_bundles / bundles_fetched`) in `[0.0, 1.0]`,
    /// or `None` when zero bundles were fetched (never `NaN` or `inf`).
    pub fn precision(&self) -> Option<f64> {
        if self.bundles_fetched == 0 {
            return None;
        }
        let ratio = (self.useful_bundles as f64) / (self.bundles_fetched as f64);
        Some(ratio.clamp(0.0, 1.0))
    }

    /// Returns speculative-fetch precision as a finite `f64` in `[0.0, 1.0]`, returning `0.0`
    /// when zero bundles were fetched (never `NaN`).
    pub fn precision_or_zero(&self) -> f64 {
        self.precision().unwrap_or(0.0)
    }
}

/// Structured discovery report returned by [`inspect_web_frontend_with`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebFrontendReport {
    pub entry_url: String,
    pub bundles_fetched: Vec<String>,
    pub api_origins: Vec<String>,
    pub endpoints: Vec<JsEndpointCandidate>,
    /// Query, body, and multipart fields recovered from bundle call sites.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_shapes: Vec<RequestShape>,
    pub hydration: HydrationExtraction,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub graphql_operations: Vec<JsGraphqlOperation>,
    #[serde(default)]
    pub auth_detected: AuthFlow,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_alternatives: Vec<AuthFlow>,
    #[serde(default)]
    pub crawl_stats: WebFrontendCrawlStats,
    /// Public SSR HTML pages whose listings/search payloads were recovered without JS bundles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssr_pages: Vec<SsrPageCapture>,
    /// First-party JS/data URLs that returned a bot challenge and were skipped.
    #[serde(default)]
    pub challenged_bundles: usize,
    /// OpenAPI/Swagger documents discovered from the live site.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub openapi_documents: Vec<DiscoveredOpenApi>,
    /// Documented SSH remotes and `git clone` URLs recovered from public HTML.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub documented_remotes: Vec<String>,
}

/// One OpenAPI document fetched from a live origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredOpenApi {
    pub url: String,
    #[serde(skip, default)]
    pub body: String,
}

/// One crawled HTML page that exposed a structured SSR listing/search payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsrPageCapture {
    pub url: String,
    pub path: String,
    #[serde(skip, default)]
    pub html: String,
    pub extraction: SsrPageExtraction,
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
const CURL_EFFECTIVE_URL_MARKER: &str = "\n__CLI_ANYTHING_EFFECTIVE_URL__:";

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
            "--max-redirs",
            "10",
            "-b",
            "",
            "--compressed",
            "--max-time",
            &timeout_secs.max(1).to_string(),
            "--max-filesize",
            &max_bytes.max(1024).to_string(),
            "-A",
            "cli-anything/0.1",
            "-w",
            "\n__CLI_ANYTHING_HTTP_STATUS__:%{http_code}\n__CLI_ANYTHING_CONTENT_TYPE__:%{content_type}\n__CLI_ANYTHING_EFFECTIVE_URL__:%{url_effective}",
        ]);
        if let Some(accept_val) = accept {
            cmd.args(["-H", &format!("Accept: {accept_val}")]);
        }
        cmd.arg("--");
        cmd.arg(url);

        let output = cmd.output().map_err(|e| {
            ToolError::new(
                ErrorKind::Network,
                format!("failed to invoke curl for '{url}': {e}"),
            )
            .with_hint("Ensure `curl` is installed and available on PATH")
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if output.status.code() == Some(63) {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!(
                        "response from '{url}' exceeded max_bundle_bytes limit ({max_bytes} bytes): {stderr}"
                    ),
                ));
            }
            return Err(ToolError::new(
                ErrorKind::Network,
                format!("failed to fetch '{url}': {stderr}"),
            ));
        }

        let raw_stdout = String::from_utf8_lossy(&output.stdout).into_owned();

        let (body_part, status_and_rest) =
            raw_stdout.rsplit_once(CURL_STATUS_MARKER).ok_or_else(|| {
                ToolError::new(
                    ErrorKind::Network,
                    format!("malformed curl response metadata for '{url}'"),
                )
            })?;

        let (status_and_ctype, effective_url) =
            match status_and_rest.split_once(CURL_EFFECTIVE_URL_MARKER) {
                Some((prefix, eff)) => {
                    let trimmed = eff.trim();
                    let resolved = if trimmed.is_empty() {
                        url.to_string()
                    } else {
                        trimmed.to_string()
                    };
                    (prefix, resolved)
                }
                None => (status_and_rest, url.to_string()),
            };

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

        check_bot_challenge_with_ctype(&effective_url, status, ctype_opt.as_deref(), body_part)?;

        Ok(WebResponse {
            url: effective_url,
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
        || path.ends_with(".ts")
        || path.ends_with(".mts")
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
            let is_html_doc =
                ct_lower.contains("text/html") || ct_lower.contains("application/xhtml+xml");
            if !is_html_doc {
                return Ok(());
            }
        }
    }

    let mut sample_len = body.len().min(8192);
    while sample_len > 0 && !body.is_char_boundary(sample_len) {
        sample_len -= 1;
    }
    let prefix = body.get(..sample_len).unwrap_or("").to_ascii_lowercase();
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
        "<title>client challenge</title>",
        "oh noes!",
        "/.within.website/",
        "anubis_challenge",
        "making sure you're not a bot",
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
    "accounts.google.com",
    "apis.google.com",
    "appleid.cdn-apple.com",
    "js.stripe.com",
    "js.braintreegateway.com",
    "kit.fontawesome.com",
    "use.fontawesome.com",
    "use.typekit.net",
    "js.qualified.com",
    "cdn.cookielaw.org",
    "consent.cookiebot.com",
    "cdn.onetrust.com",
    "js.hs-scripts.com",
    "js.hsforms.net",
    "snap.licdn.com",
    "static.ads-twitter.com",
    "analytics.tiktok.com",
    "cdn.heapanalytics.com",
    "cdn.lr-ingest.io",
    "cdn.logrocket.io",
    "cdn.bugsnag.com",
];

fn host_matches_domain(host_lower: &str, domain: &str) -> bool {
    host_lower == domain
        || host_lower
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn is_ignored_script_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    IGNORED_SCRIPT_HOSTS
        .iter()
        .any(|blocked| host_matches_domain(&lower, blocked))
}

fn is_ignored_script_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("plausible")
        || lower.contains("google-analytics")
        || lower.contains("gtag")
        || lower.ends_with("/analytics.js")
        || lower.ends_with("/fbevents.js")
}

/// Canonicalizes a candidate bundle/chunk URL prior to deduplication and fetching:
/// - Strips URL fragments (`#...`)
/// - Removes redundant trailing slashes on non-root paths
/// - Sorts query parameters deterministically and drops empty queries (`?`)
/// - Normalizes scheme/host casing and default ports via `url::Url`
pub(crate) fn canonicalize_bundle_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let Ok(mut parsed) = url::Url::parse(trimmed) else {
        return trimmed.to_string();
    };
    parsed.set_fragment(None);

    let path = parsed.path().to_string();
    if path.len() > 1 && path.ends_with('/') {
        let stripped = path.trim_end_matches('/');
        if stripped.is_empty() {
            parsed.set_path("/");
        } else {
            parsed.set_path(stripped);
        }
    }

    if parsed.query().is_some() {
        let mut pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if pairs.is_empty() {
            parsed.set_query(None);
        } else {
            pairs.sort();
            parsed.query_pairs_mut().clear().extend_pairs(pairs);
        }
    }

    parsed.to_string()
}

/// Extracts `<script ... src="...">` and `<link ... rel="modulepreload" href="...">` URLs
/// from HTML, resolves relative paths against `entry_url`, filters analytics/tracker/ad/font/CDN
/// library hosts, canonicalizes, deduplicates, and sorts deterministically.
pub fn extract_script_urls(entry_url: &str, html: &str) -> Vec<String> {
    let urls: BTreeSet<String> = extract_script_urls_raw(entry_url, html)
        .into_iter()
        .collect();
    urls.into_iter().collect()
}

/// Extracts all canonicalized script/modulepreload candidate URLs from HTML without deduplicating,
/// allowing callers to count duplicate references prior to fetching.
fn extract_script_urls_raw(entry_url: &str, html: &str) -> Vec<String> {
    static BASE_TAG_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SCRIPT_TAG_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SRC_ATTR_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static LINK_TAG_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static REL_ATTR_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static AS_ATTR_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static HREF_ATTR_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let Ok(entry_parsed) = url::Url::parse(entry_url) else {
        return Vec::new();
    };
    let href_re_opt = HREF_ATTR_RE
        .get_or_init(|| Regex::new(r#"(?is)\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#).ok())
        .as_ref();
    // Honor HTML5 `<base href="...">` (critical for Angular / PeerTube / subpath-hosted SPAs
    // that emit relative `<script src="main-*.js">` resolved against `<base href="/client/en-US/">`).
    let base = BASE_TAG_RE
        .get_or_init(|| Regex::new(r#"(?is)<base\b([^>]*)>"#).ok())
        .as_ref()
        .and_then(|re| re.captures(html))
        .and_then(|cap| cap.get(1))
        .and_then(|attrs| href_re_opt.and_then(|hre| hre.captures(attrs.as_str())))
        .and_then(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)))
        .and_then(|raw_base| entry_parsed.join(raw_base.as_str().trim()).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .unwrap_or(entry_parsed);
    let mut urls = Vec::new();

    // 1. <script ... src="...">
    if let Some(tag_re) = SCRIPT_TAG_RE
        .get_or_init(|| Regex::new(r#"(?is)<script\b([^>]*)>"#).ok())
        .as_ref()
        && let Some(src_re) = SRC_ATTR_RE
            .get_or_init(|| {
                Regex::new(r#"(?is)\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#).ok()
            })
            .as_ref()
    {
        for cap in tag_re.captures_iter(html) {
            if let Some(attrs) = cap.get(1)
                && let Some(src_cap) = src_re.captures(attrs.as_str())
                && let Some(raw_src) = src_cap
                    .get(1)
                    .or_else(|| src_cap.get(2))
                    .or_else(|| src_cap.get(3))
            {
                maybe_push_script_url(&base, raw_src.as_str().trim(), &mut urls);
            }
        }
    }

    // 2. <link ... rel="modulepreload" ... href="..."> or <link ... rel="preload" as="script" ... href="...">
    if let Some(link_re) = LINK_TAG_RE
        .get_or_init(|| Regex::new(r#"(?is)<link\b([^>]*)>"#).ok())
        .as_ref()
        && let Some(rel_re) = REL_ATTR_RE
            .get_or_init(|| {
                Regex::new(r#"(?is)\brel\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#).ok()
            })
            .as_ref()
        && let Some(as_re) = AS_ATTR_RE
            .get_or_init(|| {
                Regex::new(r#"(?is)\bas\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#).ok()
            })
            .as_ref()
        && let Some(href_re) = HREF_ATTR_RE
            .get_or_init(|| {
                Regex::new(r#"(?is)\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#).ok()
            })
            .as_ref()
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
            let is_preload = rel_val.is_some_and(|val| {
                val.split_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("preload"))
            });
            let is_as_script = as_re
                .captures(attrs)
                .and_then(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)))
                .is_some_and(|m| m.as_str().trim().eq_ignore_ascii_case("script"));
            if !is_modulepreload && !is_preload {
                continue;
            }
            if let Some(href_cap) = href_re.captures(attrs)
                && let Some(raw_href) = href_cap
                    .get(1)
                    .or_else(|| href_cap.get(2))
                    .or_else(|| href_cap.get(3))
            {
                let href_trimmed = raw_href.as_str().trim();
                let is_ts_or_js_asset = {
                    let path_part = href_trimmed
                        .split(['?', '#'])
                        .next()
                        .unwrap_or(href_trimmed)
                        .to_ascii_lowercase();
                    path_part.ends_with(".ts")
                        || path_part.ends_with(".mts")
                        || path_part.ends_with(".js")
                        || path_part.ends_with(".mjs")
                };
                if is_modulepreload || is_as_script || is_ts_or_js_asset {
                    maybe_push_script_url(&base, href_trimmed, &mut urls);
                }
            }
        }
    }

    // 3. `<script type="importmap">` module specifiers (Rails importmap, es-module-shims).
    static IMPORTMAP_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = IMPORTMAP_RE
        .get_or_init(|| {
            Regex::new(r#"(?is)<script\b[^>]*\btype\s*=\s*["']?importmap["']?[^>]*>(.*?)</script>"#)
                .ok()
        })
        .as_ref()
    {
        for cap in re.captures_iter(html) {
            let Some(Ok(map)) = cap
                .get(1)
                .map(|m| serde_json::from_str::<serde_json::Value>(m.as_str()))
            else {
                continue;
            };
            let scoped = map
                .get("scopes")
                .and_then(serde_json::Value::as_object)
                .into_iter()
                .flat_map(|scopes| scopes.values());
            for imports in std::iter::once(map.get("imports")).flatten().chain(scoped) {
                for target in imports.as_object().into_iter().flat_map(|o| o.values()) {
                    if let Some(raw) = target.as_str() {
                        maybe_push_script_url(&base, raw.trim(), &mut urls);
                    }
                }
            }
        }
    }

    // 4. Inline `<script>` dynamic `import("...")` module entrypoints (SvelteKit `/_app/immutable/entry/*`, Vite).
    static INLINE_IMPORT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = INLINE_IMPORT_RE
        .get_or_init(|| {
            Regex::new(r#"\bimport\s*\(\s*["']([^"'\s]+\.(?:m?js)(?:\?[^"'\s]*)?)["']\s*\)"#).ok()
        })
        .as_ref()
    {
        for cap in re.captures_iter(html).take(64) {
            if let Some(m) = cap.get(1) {
                maybe_push_script_url(&base, m.as_str().trim(), &mut urls);
            }
        }
    }

    // 5. Astro / island framework attributes (`component-url="/assets/*.js"`, `renderer-url="/assets/*.js"`).
    static ISLAND_URL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = ISLAND_URL_RE
        .get_or_init(|| {
            Regex::new(r#"(?i)\b(?:component-url|renderer-url)\s*=\s*["']([^"'\s]+\.(?:m?js)(?:\?[^"'\s]*)?)["']"#).ok()
        })
        .as_ref()
    {
        for cap in re.captures_iter(html).take(64) {
            if let Some(m) = cap.get(1) {
                maybe_push_script_url(&base, m.as_str().trim(), &mut urls);
            }
        }
    }

    // 6. TanStack Start / React Router v7 / Vite SSR inline hydration manifests
    // (e.g. `preloads:["/assets/index-MHM_LPsG.js", ...]`) when explicit script tags are absent.
    static MANIFEST_ASSET_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if urls.is_empty()
        && let Some(re) = MANIFEST_ASSET_RE
            .get_or_init(|| {
                Regex::new(
                    r#"["'](/(?:assets|_next/static|_app/immutable|build/assets|static/js)/[A-Za-z0-9._/@-]+\.m?js)["']"#,
                )
                .ok()
            })
            .as_ref()
    {
        for cap in re.captures_iter(html).take(48) {
            if let Some(m) = cap.get(1) {
                maybe_push_script_url(&base, m.as_str().trim(), &mut urls);
            }
        }
    }

    urls
}

/// Extracts HTMX `hx-get`/`hx-post`/`hx-put`/`hx-patch`/`hx-delete` attributes (and `data-hx-*`)
/// as well as HTML `<form method="..." action="...">` endpoints with non-trivial action paths.
pub(crate) fn extract_html_hypermedia_endpoints(
    entry_url: &str,
    html: &str,
) -> Vec<JsEndpointCandidate> {
    static HX_ATTR_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static FORM_TAG_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static ACTION_ATTR_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static METHOD_ATTR_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let Ok(base) = url::Url::parse(entry_url) else {
        return Vec::new();
    };
    let entry_origin = base.origin().ascii_serialization();
    let mut out = Vec::new();

    let resolve_hypermedia_target = |raw: &str| -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed == "/"
            || trimmed == "."
            || trimmed.starts_with('#')
            || trimmed.starts_with("javascript:")
            || trimmed.starts_with("mailto:")
            || trimmed.starts_with("data:")
        {
            return None;
        }
        if trimmed.starts_with('/')
            || trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
        {
            return Some(trimmed.to_string());
        }
        let resolved = base.join(trimmed).ok()?;
        if !matches!(resolved.scheme(), "http" | "https") {
            return None;
        }
        if resolved.origin().ascii_serialization() == entry_origin {
            Some(resolved.path().to_string())
        } else {
            Some(resolved.to_string())
        }
    };

    // 1. HTMX attributes: hx-get, hx-post, hx-put, hx-patch, hx-delete (and data-hx-*)
    if let Some(hx_re) = HX_ATTR_RE
        .get_or_init(|| {
            Regex::new(
                r#"(?i)\b(?:data-)?hx-(get|post|put|patch|delete)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#,
            )
            .ok()
        })
        .as_ref()
    {
        for cap in hx_re.captures_iter(html) {
            let Some(verb_m) = cap.get(1) else {
                continue;
            };
            let Some(raw_m) = cap.get(2).or_else(|| cap.get(3)).or_else(|| cap.get(4)) else {
                continue;
            };
            if let Some(target) = resolve_hypermedia_target(raw_m.as_str()) {
                let verb = verb_m.as_str().to_ascii_uppercase();
                let call_site = format!("html:hx-{}", verb.to_ascii_lowercase());
                out.push(JsEndpointCandidate {
                    method: verb,
                    path: target,
                    call_site,
                });
            }
        }
    }

    // 2. HTML <form method="..." action="...">
    if let Some(form_re) = FORM_TAG_RE
        .get_or_init(|| Regex::new(r#"(?is)<form\b([^>]*)>"#).ok())
        .as_ref()
        && let Some(action_re) = ACTION_ATTR_RE
            .get_or_init(|| {
                Regex::new(r#"(?is)\baction\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#).ok()
            })
            .as_ref()
        && let Some(method_re) = METHOD_ATTR_RE
            .get_or_init(|| {
                Regex::new(r#"(?is)\bmethod\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#).ok()
            })
            .as_ref()
    {
        for cap in form_re.captures_iter(html) {
            let Some(attrs) = cap.get(1).map(|m| m.as_str()) else {
                continue;
            };
            let Some(action_m) = action_re
                .captures(attrs)
                .and_then(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)))
            else {
                continue;
            };
            let Some(target) = resolve_hypermedia_target(action_m.as_str()) else {
                continue;
            };
            let method = method_re
                .captures(attrs)
                .and_then(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)))
                .map(|m| m.as_str().trim().to_ascii_uppercase())
                .filter(|m| matches!(m.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE"))
                .unwrap_or_else(|| "GET".to_string());
            out.push(JsEndpointCandidate {
                method,
                path: target,
                call_site: "html:form".to_string(),
            });
        }
    }

    out
}

#[derive(Debug, Default)]
pub(crate) struct HtmlLinkDiscovery {
    pub(crate) endpoints: Vec<JsEndpointCandidate>,
    pub(crate) wp_json_roots: Vec<String>,
}

/// Extracts machine-readable API, feed, OpenSearch, EditURI/RSD, and WordPress `api.w.org`
/// discovery `<link>` tags from an HTML document.
pub(crate) fn extract_html_link_discovery(entry_url: &str, html: &str) -> HtmlLinkDiscovery {
    static LINK_TAG_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static REL_ATTR_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static TYPE_ATTR_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static HREF_ATTR_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let mut out = HtmlLinkDiscovery::default();
    let Ok(base) = url::Url::parse(entry_url) else {
        return out;
    };
    let entry_origin = base.origin().ascii_serialization();
    let mut seen_wp_roots = BTreeSet::new();

    let Some(link_re) = LINK_TAG_RE
        .get_or_init(|| Regex::new(r#"(?is)<link\b([^>]*)>"#).ok())
        .as_ref()
    else {
        return out;
    };
    let Some(rel_re) = REL_ATTR_RE
        .get_or_init(|| Regex::new(r#"(?is)\brel\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#).ok())
        .as_ref()
    else {
        return out;
    };
    let Some(type_re) = TYPE_ATTR_RE
        .get_or_init(|| Regex::new(r#"(?is)\btype\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#).ok())
        .as_ref()
    else {
        return out;
    };
    let Some(href_re) = HREF_ATTR_RE
        .get_or_init(|| Regex::new(r#"(?is)\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))"#).ok())
        .as_ref()
    else {
        return out;
    };

    for cap in link_re.captures_iter(html) {
        let Some(attrs) = cap.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let Some(href_raw) = href_re
            .captures(attrs)
            .and_then(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)))
            .map(|m| m.as_str().trim().replace("&amp;", "&"))
        else {
            continue;
        };
        if href_raw.is_empty()
            || href_raw.starts_with('#')
            || href_raw.starts_with("javascript:")
            || href_raw.starts_with("data:")
        {
            continue;
        }
        let Ok(resolved) = base.join(&href_raw) else {
            continue;
        };
        if !matches!(resolved.scheme(), "http" | "https") {
            continue;
        }
        // Only follow same-origin discovery links so third-party embeds/CDNs are never imported.
        if resolved.origin().ascii_serialization() != entry_origin {
            continue;
        }
        let clean_path = resolved.path().to_string();
        if clean_path.is_empty() || clean_path == "/" {
            continue;
        }

        let rel_val = rel_re
            .captures(attrs)
            .and_then(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)))
            .map(|m| m.as_str().to_ascii_lowercase())
            .unwrap_or_default();
        let type_val = type_re
            .captures(attrs)
            .and_then(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)))
            .map(|m| m.as_str().trim().to_ascii_lowercase())
            .unwrap_or_default();
        let rel_tokens: Vec<&str> = rel_val.split_whitespace().collect();

        if rel_tokens
            .iter()
            .any(|t| *t == "https://api.w.org/" || *t == "http://api.w.org/")
        {
            let root_url = format!("{}{}", entry_origin, clean_path);
            if seen_wp_roots.insert(root_url.clone()) {
                out.wp_json_roots.push(root_url);
            }
            out.endpoints.push(JsEndpointCandidate {
                method: "GET".to_string(),
                path: clean_path,
                call_site: "html:link-wp-json".to_string(),
            });
            continue;
        }

        if rel_tokens
            .iter()
            .any(|t| matches!(*t, "service-desc" | "api"))
            || matches!(
                type_val.as_str(),
                "application/json"
                    | "application/feed+json"
                    | "application/hal+json"
                    | "application/vnd.api+json"
                    | "application/openapi+json"
            )
        {
            out.endpoints.push(JsEndpointCandidate {
                method: "GET".to_string(),
                path: clean_path,
                call_site: "html:link-api".to_string(),
            });
            continue;
        }

        if rel_tokens.contains(&"edituri") || type_val == "application/rsd+xml" {
            out.endpoints.push(JsEndpointCandidate {
                method: "GET".to_string(),
                path: clean_path,
                call_site: "html:link-rsd".to_string(),
            });
            continue;
        }

        if rel_tokens.contains(&"search") && type_val == "application/opensearchdescription+xml" {
            out.endpoints.push(JsEndpointCandidate {
                method: "GET".to_string(),
                path: clean_path,
                call_site: "html:link-opensearch".to_string(),
            });
            continue;
        }

        if rel_tokens.contains(&"alternate")
            && matches!(
                type_val.as_str(),
                "application/rss+xml" | "application/atom+xml"
            )
        {
            out.endpoints.push(JsEndpointCandidate {
                method: "GET".to_string(),
                path: clean_path,
                call_site: "html:link-feed".to_string(),
            });
        }
    }

    out
}

/// Converts a WordPress REST API PCRE route key such as `/wp/v2/posts/(?P<id>[\d]+)`
/// into a canonical URI template `/wp/v2/posts/{id}`.
fn wp_route_to_template(route: &str) -> Option<String> {
    let bytes = route.as_bytes();
    let mut out = String::with_capacity(route.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"(?P<") {
            let name_start = i + 4;
            let rel_end = route[name_start..].find('>')?;
            let name = &route[name_start..name_start + rel_end];
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return None;
            }
            let mut depth = 1usize;
            let mut j = name_start + rel_end + 1;
            let mut in_class = false;
            while j < bytes.len() && depth > 0 {
                match bytes[j] {
                    b'\\' => {
                        j = (j + 2).min(bytes.len());
                        continue;
                    }
                    b'[' if !in_class => in_class = true,
                    b']' if in_class => in_class = false,
                    b'(' if !in_class => depth += 1,
                    b')' if !in_class => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if depth != 0 {
                return None;
            }
            out.push('{');
            out.push_str(name);
            out.push('}');
            i = j;
        } else if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if let Some(ch) = route[i + 1..].chars().next() {
                out.push(ch);
                i += 1 + ch.len_utf8();
            } else {
                break;
            }
        } else if let Some(ch) = route[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    if out.contains('(') || out.contains('?') || out.contains('*') || out.contains('^') {
        return None;
    }
    Some(out)
}

/// Parses a WordPress `/wp-json/` or `/wp-json/wp/v2/` discovery document into
/// deterministic REST endpoint candidates and returns whether `application-passwords`
/// authentication was advertised.
pub(crate) fn parse_wp_json_routes(
    wp_json_root: &str,
    body: &str,
) -> (Vec<JsEndpointCandidate>, bool) {
    const MAX_WP_ROUTES: usize = 80;

    let Ok(doc) = serde_json::from_str::<serde_json::Value>(body) else {
        return (Vec::new(), false);
    };
    let has_app_passwords = doc
        .pointer("/authentication/application-passwords")
        .is_some();
    let prefix = url::Url::parse(wp_json_root).ok().map_or_else(
        || "/wp-json".to_string(),
        |u| u.path().trim_end_matches('/').to_string(),
    );

    let mut out = Vec::new();
    let Some(routes) = doc.get("routes").and_then(serde_json::Value::as_object) else {
        return (out, has_app_passwords);
    };
    for (route_key, meta) in routes {
        if out.len() >= MAX_WP_ROUTES {
            break;
        }
        let trimmed = route_key.trim();
        if trimmed.is_empty() || trimmed == "/" {
            continue;
        }
        let Some(template) = wp_route_to_template(trimmed) else {
            continue;
        };
        let full_path = if template.starts_with('/') {
            format!("{prefix}{template}")
        } else {
            format!("{prefix}/{template}")
        };
        let methods: Vec<String> = meta
            .get("methods")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(|m| m.trim().to_ascii_uppercase())
                    .filter(|m| matches!(m.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE"))
                    .collect()
            })
            .unwrap_or_default();
        for method in methods {
            if out.len() >= MAX_WP_ROUTES {
                break;
            }
            out.push(JsEndpointCandidate {
                method,
                path: full_path.clone(),
                call_site: "wp-json:routes".to_string(),
            });
        }
    }
    (out, has_app_passwords)
}

fn maybe_push_script_url(base: &url::Url, raw: &str, out: &mut Vec<String>) {
    if raw.is_empty()
        || raw.starts_with("data:")
        || raw.starts_with("javascript:")
        || raw.contains('\'')
        || raw.contains('"')
        || raw.contains('+')
        || raw.contains("${")
        || raw.contains("js-tracking")
    {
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
    out.push(canonicalize_bundle_url(resolved.as_str()));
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
    let crawl_start = Instant::now();
    let crawl_cfg = opts.crawl_config();

    let remaining_timeout_secs = || -> u64 {
        let elapsed_ms = u64::try_from(crawl_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let rem_secs = crawl_cfg
            .max_crawl_duration_ms
            .saturating_sub(elapsed_ms)
            .div_ceil(1000)
            .max(1);
        opts.timeout_secs.min(rem_secs).max(1)
    };

    let mut parsed_entry = url::Url::parse(entry_url).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid web URL '{entry_url}': {e}"),
        )
    })?;
    if !matches!(parsed_entry.scheme(), "http" | "https") {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "unsupported URL scheme '{}'; expected http:// or https://",
                parsed_entry.scheme()
            ),
        ));
    }

    let html_resp = fetcher.fetch(
        entry_url,
        Some("text/html,application/xhtml+xml,application/json,application/xml;q=0.9,*/*;q=0.8"),
        crawl_cfg.max_bundle_bytes,
        remaining_timeout_secs(),
    )?;
    let effective_entry_url = if !html_resp.url.is_empty()
        && let Ok(eff) = url::Url::parse(&html_resp.url)
        && matches!(eff.scheme(), "http" | "https")
    {
        parsed_entry = eff;
        html_resp.url.as_str()
    } else {
        entry_url
    };
    let entry_origin = parsed_entry.origin().ascii_serialization();
    let entry_host = parsed_entry
        .host_str()
        .unwrap_or_default()
        .to_ascii_lowercase();

    check_bot_challenge_with_ctype(
        effective_entry_url,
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

    // Route-split apps load most API clients from other pages' chunks.
    let mut pages = vec![(effective_entry_url.to_string(), html_resp.body.clone())];
    for raw in &opts.extra_pages {
        if crawl_start.elapsed().as_millis() >= u128::from(crawl_cfg.max_crawl_duration_ms) {
            break;
        }
        let page = parsed_entry
            .join(raw)
            .ok()
            .filter(|u| u.origin() == parsed_entry.origin())
            .ok_or_else(|| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("page '{raw}' is not a path or URL on {entry_origin}"),
                )
            })?;
        let resp = fetcher.fetch(
            page.as_str(),
            Some("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            crawl_cfg.max_bundle_bytes,
            remaining_timeout_secs(),
        )?;
        let eff_page = if !resp.url.is_empty()
            && let Ok(eff) = url::Url::parse(&resp.url)
            && matches!(eff.scheme(), "http" | "https")
        {
            resp.url
        } else {
            page.to_string()
        };
        check_bot_challenge_with_ctype(
            &eff_page,
            resp.status,
            resp.content_type.as_deref(),
            &resp.body,
        )?;
        if !(200..300).contains(&resp.status) {
            return Err(ToolError::new(
                ErrorKind::Network,
                format!("page '{page}' returned HTTP {}", resp.status),
            ));
        }
        pages.push((eff_page, resp.body));
    }

    // Follow same-origin login/sign-in links so HTML password forms are visible without --page.
    let mut login_fetches = 0usize;
    let mut pending_login = Vec::new();
    for (page_url, page_html) in &pages {
        for login_url in extract_login_page_urls(page_url, page_html) {
            if pages.iter().any(|(u, _)| u == &login_url)
                || pending_login.iter().any(|u| u == &login_url)
            {
                continue;
            }
            pending_login.push(login_url);
        }
    }
    for login_url in pending_login {
        if login_fetches >= 2
            || crawl_start.elapsed().as_millis() >= u128::from(crawl_cfg.max_crawl_duration_ms)
        {
            break;
        }
        let Ok(resp) = fetcher.fetch(
            &login_url,
            Some("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            crawl_cfg.max_bundle_bytes,
            remaining_timeout_secs(),
        ) else {
            continue;
        };
        if check_bot_challenge_with_ctype(
            &resp.url,
            resp.status,
            resp.content_type.as_deref(),
            &resp.body,
        )
        .is_err()
            || !(200..300).contains(&resp.status)
        {
            continue;
        }
        login_fetches += 1;
        pages.push((
            if resp.url.is_empty() {
                login_url
            } else {
                resp.url
            },
            resp.body,
        ));
    }

    let hydration = extract_web_hydration(&html_resp.body);

    let mut crawl_stats = WebFrontendCrawlStats::default();
    let mut seen_urls: BTreeSet<String> = BTreeSet::new();
    let mut unique_hop0_urls: Vec<String> = Vec::new();
    for raw_url in pages
        .iter()
        .flat_map(|(url, html)| extract_script_urls_raw(url, html))
    {
        let canon = canonicalize_bundle_url(&raw_url);
        if seen_urls.insert(canon.clone()) {
            crawl_stats.bundles_discovered += 1;
            unique_hop0_urls.push(canon);
        } else {
            crawl_stats.bundles_deduped += 1;
        }
    }

    let mut bundles_fetched = Vec::new();
    let mut challenged_bundles = 0usize;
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
    let mut graphql_ops: BTreeSet<JsGraphqlOperation> =
        extract_js_graphql_operations(&html_resp.body)
            .into_iter()
            .collect();

    // Seed with public SSR HTML payloads (`__NEXT_DATA__`, listing JSON-LD) before JS crawl.
    // EdgeProp listing pages are reachable as HTML while `/listing/_next/static/*` chunks 403.
    let mut ssr_pages = Vec::new();
    for (page_url, page_html) in &pages {
        let extraction = extract_ssr_page_json(page_html).or_else(|| {
            extract_json_api_payload(page_html).map(|mut extracted| {
                if let Ok(parsed) = url::Url::parse(page_url) {
                    let mut keys: BTreeSet<String> = extracted.query_keys.into_iter().collect();
                    for (k, _) in parsed.query_pairs() {
                        if !k.is_empty()
                            && k.len() <= 64
                            && k.chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                        {
                            keys.insert(k.into_owned());
                        }
                    }
                    extracted.query_keys = keys.into_iter().collect();
                }
                extracted
            })
        });
        if let Some(extraction) = extraction
            && let Ok(parsed) = url::Url::parse(page_url)
        {
            let path = parsed.path().to_string();
            if path.len() > 1
                && let Some((_, clean_path)) =
                    normalize_ssr_page_path(&path, &entry_origin, &entry_host)
            {
                record_candidate(
                    &mut endpoint_map,
                    "GET",
                    clean_path.clone(),
                    format!("html:ssr-{}", extraction.kind),
                );
                let urls = listing_urls_from_payload(&extraction.payload);
                if let Some(template) = infer_listing_detail_template(&urls) {
                    record_candidate(
                        &mut endpoint_map,
                        "GET",
                        template,
                        "html:ssr-detail".to_string(),
                    );
                }
                ssr_pages.push(SsrPageCapture {
                    url: page_url.clone(),
                    path: clean_path,
                    html: page_html.clone(),
                    extraction,
                });
            }
        }
    }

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
                "GET",
                clean_path,
                "html:hydration".to_string(),
            );
        }
    }

    // Seed with HTML hypermedia endpoints (HTMX `hx-*` attributes and `<form action="...">`)
    // and machine-readable `<link>` discovery tags across all crawled pages.
    let mut wp_json_roots = Vec::new();
    let mut seen_wp_roots = BTreeSet::new();
    for (page_url, page_html) in &pages {
        for cand in extract_html_hypermedia_endpoints(page_url, page_html) {
            if let Some((origin_opt, clean_path)) =
                normalize_and_filter_api_candidate(&cand.path, &entry_origin, &entry_host)
            {
                if let Some(origin) = origin_opt
                    && is_valid_api_origin(&origin)
                {
                    api_origins.insert(origin);
                }
                record_candidate(&mut endpoint_map, &cand.method, clean_path, cand.call_site);
            } else if cand.call_site == "html:form"
                && cand.method == "POST"
                && cand.path.starts_with('/')
                && !cand.path.starts_with("//")
                && cand.path.len() > 1
            {
                let clean_path = cand
                    .path
                    .split(['?', '#'])
                    .next()
                    .unwrap_or(&cand.path)
                    .to_string();
                if !clean_path.is_empty() && clean_path != "/" {
                    record_candidate(&mut endpoint_map, &cand.method, clean_path, cand.call_site);
                }
            }
        }

        let link_disc = extract_html_link_discovery(page_url, page_html);
        for root in link_disc.wp_json_roots {
            if seen_wp_roots.insert(root.clone()) {
                wp_json_roots.push(root);
            }
        }
        for cand in link_disc.endpoints {
            if let Some((origin_opt, clean_path)) =
                normalize_and_filter_api_candidate(&cand.path, &entry_origin, &entry_host)
            {
                if let Some(origin) = origin_opt
                    && is_valid_api_origin(&origin)
                {
                    api_origins.insert(origin);
                }
                record_candidate(&mut endpoint_map, &cand.method, clean_path, cand.call_site);
            } else if cand.path.starts_with('/')
                && !cand.path.starts_with("//")
                && cand.path.len() > 1
            {
                record_candidate(&mut endpoint_map, &cand.method, cand.path, cand.call_site);
            }
        }
    }

    // If the page advertises a WordPress REST API (`rel="https://api.w.org/"`), fetch its
    // same-origin discovery index (and `/wp/v2/` namespace if root omits `routes`) within budget.
    if let Some(wp_root) = wp_json_roots.first()
        && crawl_start.elapsed().as_millis() < u128::from(crawl_cfg.max_crawl_duration_ms)
    {
        let mut wp_candidates = Vec::new();
        if let Ok(resp) = fetcher.fetch(
            wp_root,
            Some("application/json"),
            crawl_cfg.max_bundle_bytes,
            remaining_timeout_secs(),
        ) && (200..300).contains(&resp.status)
        {
            let (routes, _has_app_pw) = parse_wp_json_routes(wp_root, &resp.body);
            wp_candidates.extend(routes);
        }
        if wp_candidates.is_empty()
            && crawl_start.elapsed().as_millis() < u128::from(crawl_cfg.max_crawl_duration_ms)
        {
            let v2_url = format!("{}/wp/v2/", wp_root.trim_end_matches('/'));
            if let Ok(resp) = fetcher.fetch(
                &v2_url,
                Some("application/json"),
                crawl_cfg.max_bundle_bytes,
                remaining_timeout_secs(),
            ) && (200..300).contains(&resp.status)
            {
                let (routes, _has_app_pw) = parse_wp_json_routes(wp_root, &resp.body);
                wp_candidates.extend(routes);
            }
        }
        for cand in wp_candidates {
            record_candidate(&mut endpoint_map, &cand.method, cand.path, cand.call_site);
        }
    }

    // Also run minified fallback over inline scripts in HTML.
    for cand in extract_minified_bundle_endpoints(&html_resp.body, &entry_origin, &entry_host) {
        let is_ws_url = cand.path.starts_with("ws://") || cand.path.starts_with("wss://");
        if let Some((origin_opt, clean_path)) =
            normalize_and_filter_api_candidate(&cand.path, &entry_origin, &entry_host)
        {
            if let Some(origin) = origin_opt
                && is_valid_api_origin(&origin)
            {
                api_origins.insert(origin);
            }
            let method = if is_ws_url {
                "WS"
            } else {
                cand.method.as_str()
            };
            record_candidate(&mut endpoint_map, method, clean_path, cand.call_site);
        }
    }

    // Prioritize entry scripts (e.g. `/entry/`, `app.`, `main.`, `index.`) deterministically ahead
    // of generic preloaded chunks when `unique_hop0_urls.len() > crawl_cfg.max_bundles`, and reserve
    // up to 1/4 of the bundle budget (max 8) for 1-hop Vite/Nuxt/Rollup/SvelteKit dynamic chunks.
    let ordered_hop0 = prioritize_hop0_scripts(&unique_hop0_urls);
    let hop1_reserve = if ordered_hop0.len() > crawl_cfg.max_bundles && crawl_cfg.max_bundles >= 4 {
        (crawl_cfg.max_bundles / 4).min(8)
    } else {
        0
    };
    let hop0_initial_cap = crawl_cfg.max_bundles.saturating_sub(hop1_reserve);

    let mut shapes = ShapeCollector::default();
    let mut hop1_chunk_urls: BTreeSet<String> = BTreeSet::new();
    let mut deferred_hop0: Vec<String> = Vec::new();

    // Helper closure: merge one analyzed bundle in deterministic original order and return
    // whether it yielded >=1 endpoint.
    let mut merge_analysis =
        |analysis: BundleAnalysis, mut hop1_out: Option<&mut BTreeSet<String>>| -> bool {
            let mut yielded_endpoint = false;
            auth_signals.merge(analysis.auth_signals);
            for origin in analysis.api_origins {
                if is_valid_api_origin(&origin) {
                    api_origins.insert(origin);
                }
            }
            for op in analysis.graphql_ops {
                graphql_ops.insert(op);
            }
            if let Some(hop1_urls) = hop1_out.as_deref_mut() {
                for raw_chunk_url in analysis.dynamic_chunk_urls {
                    let canon = canonicalize_bundle_url(&raw_chunk_url);
                    if seen_urls.insert(canon.clone()) {
                        crawl_stats.bundles_discovered += 1;
                        hop1_urls.insert(canon);
                    } else {
                        crawl_stats.bundles_deduped += 1;
                    }
                }
            }

            shapes.merge(analysis.shapes);
            let filename = analysis.filename;

            for cand in analysis.ast_cands {
                let is_ws_url = cand.path.starts_with("ws://") || cand.path.starts_with("wss://");
                if let Some((origin_opt, clean_path)) =
                    normalize_and_filter_api_candidate(&cand.path, &entry_origin, &entry_host)
                {
                    if let Some(origin) = origin_opt
                        && is_valid_api_origin(&origin)
                    {
                        api_origins.insert(origin);
                    }
                    ast_resolved_paths.insert(clean_path.clone());
                    let method = if is_ws_url {
                        "WS"
                    } else {
                        cand.method.as_str()
                    };
                    record_candidate(
                        &mut endpoint_map,
                        method,
                        clean_path,
                        format!("ast:{}:{}", filename, cand.call_site),
                    );
                    yielded_endpoint = true;
                }
            }

            for cand in analysis.minified_cands {
                let is_ws_url = cand.path.starts_with("ws://") || cand.path.starts_with("wss://");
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
                        yielded_endpoint = true;
                        continue;
                    }
                    let method = if is_ws_url {
                        "WS"
                    } else {
                        cand.method.as_str()
                    };
                    record_candidate(
                        &mut endpoint_map,
                        method,
                        clean_path,
                        format!("bundle:{}:{}", filename, cand.call_site),
                    );
                    yielded_endpoint = true;
                }
            }
            yielded_endpoint
        };

    let is_budget_exhausted =
        |fetched: usize, total_bytes: usize, max_bundles_cap: usize| -> bool {
            fetched >= max_bundles_cap
                || total_bytes >= crawl_cfg.max_total_bundle_bytes
                || crawl_start.elapsed().as_millis() >= u128::from(crawl_cfg.max_crawl_duration_ms)
        };

    // Pass 1: Fetch hop-0 scripts up to `hop0_initial_cap` within total byte/time budgets,
    // then analyze fetched bundles in parallel across available CPU cores.
    let mut hop0_fetched_batch: Vec<(String, String)> = Vec::new();
    for bundle_url in ordered_hop0 {
        if is_budget_exhausted(
            bundles_fetched.len(),
            crawl_stats.total_bundle_bytes,
            crawl_cfg.max_bundles,
        ) {
            crawl_stats.bundles_skipped_budget += 1;
            continue;
        }
        if bundles_fetched.len() >= hop0_initial_cap {
            deferred_hop0.push(bundle_url);
            continue;
        }
        let remaining_bytes = crawl_cfg
            .max_total_bundle_bytes
            .saturating_sub(crawl_stats.total_bundle_bytes);
        let per_fetch_max_bytes = crawl_cfg.max_bundle_bytes.min(remaining_bytes);
        let resp = match fetcher.fetch(
            &bundle_url,
            Some("application/javascript,text/javascript,*/*;q=0.8"),
            per_fetch_max_bytes,
            remaining_timeout_secs(),
        ) {
            Ok(r) => r,
            Err(err) if err.kind == ErrorKind::BotChallengeRequired => {
                let is_first_party = url::Url::parse(&bundle_url)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                    .is_some_and(|h| h == entry_host);
                if is_first_party {
                    challenged_bundles = challenged_bundles.saturating_add(1);
                }
                if is_first_party && bundles_fetched.is_empty() && ssr_pages.is_empty() {
                    return Err(err);
                }
                continue;
            }
            Err(_) => continue,
        };
        if !(200..300).contains(&resp.status) {
            continue;
        }
        crawl_stats.total_bundle_bytes = crawl_stats
            .total_bundle_bytes
            .saturating_add(resp.body.len());
        bundles_fetched.push(bundle_url.clone());
        crawl_stats.bundles_fetched = bundles_fetched.len();
        hop0_fetched_batch.push((bundle_url, resp.body));
    }
    for analysis in analyze_bundle_batch(&hop0_fetched_batch, &entry_origin, &entry_host, true) {
        if merge_analysis(analysis, Some(&mut hop1_chunk_urls)) {
            crawl_stats.useful_bundles += 1;
        }
    }
    drop(hop0_fetched_batch);

    // Pass 2: Follow 1-hop dynamic/static JS chunks discovered in hop-0 bundles within budgets.
    let mut hop1_fetched_batch: Vec<(String, String)> = Vec::new();
    for chunk_url in hop1_chunk_urls {
        if is_budget_exhausted(
            bundles_fetched.len(),
            crawl_stats.total_bundle_bytes,
            crawl_cfg.max_bundles,
        ) {
            crawl_stats.bundles_skipped_budget += 1;
            continue;
        }
        let remaining_bytes = crawl_cfg
            .max_total_bundle_bytes
            .saturating_sub(crawl_stats.total_bundle_bytes);
        let per_fetch_max_bytes = crawl_cfg.max_bundle_bytes.min(remaining_bytes);
        let resp = match fetcher.fetch(
            &chunk_url,
            Some("application/javascript,text/javascript,*/*;q=0.8"),
            per_fetch_max_bytes,
            remaining_timeout_secs(),
        ) {
            Ok(r) => r,
            Err(err) if err.kind == ErrorKind::BotChallengeRequired => {
                challenged_bundles = challenged_bundles.saturating_add(1);
                continue;
            }
            Err(_) => continue,
        };
        if !(200..300).contains(&resp.status) {
            continue;
        }
        crawl_stats.total_bundle_bytes = crawl_stats
            .total_bundle_bytes
            .saturating_add(resp.body.len());
        bundles_fetched.push(chunk_url.clone());
        crawl_stats.bundles_fetched = bundles_fetched.len();
        hop1_fetched_batch.push((chunk_url, resp.body));
    }
    for analysis in analyze_bundle_batch(&hop1_fetched_batch, &entry_origin, &entry_host, false) {
        if merge_analysis(analysis, None) {
            crawl_stats.useful_bundles += 1;
        }
    }
    drop(hop1_fetched_batch);

    // Pass 3: If hop-1 chunks did not consume the remaining budget, fetch deferred hop-0 scripts.
    let mut deferred_fetched_batch: Vec<(String, String)> = Vec::new();
    for bundle_url in deferred_hop0 {
        if is_budget_exhausted(
            bundles_fetched.len(),
            crawl_stats.total_bundle_bytes,
            crawl_cfg.max_bundles,
        ) {
            crawl_stats.bundles_skipped_budget += 1;
            continue;
        }
        let remaining_bytes = crawl_cfg
            .max_total_bundle_bytes
            .saturating_sub(crawl_stats.total_bundle_bytes);
        let per_fetch_max_bytes = crawl_cfg.max_bundle_bytes.min(remaining_bytes);
        let resp = match fetcher.fetch(
            &bundle_url,
            Some("application/javascript,text/javascript,*/*;q=0.8"),
            per_fetch_max_bytes,
            remaining_timeout_secs(),
        ) {
            Ok(r) => r,
            Err(err) if err.kind == ErrorKind::BotChallengeRequired => {
                challenged_bundles = challenged_bundles.saturating_add(1);
                continue;
            }
            Err(_) => continue,
        };
        if !(200..300).contains(&resp.status) {
            continue;
        }
        crawl_stats.total_bundle_bytes = crawl_stats
            .total_bundle_bytes
            .saturating_add(resp.body.len());
        bundles_fetched.push(bundle_url.clone());
        crawl_stats.bundles_fetched = bundles_fetched.len();
        deferred_fetched_batch.push((bundle_url, resp.body));
    }
    for analysis in analyze_bundle_batch(&deferred_fetched_batch, &entry_origin, &entry_host, false)
    {
        if merge_analysis(analysis, None) {
            crawl_stats.useful_bundles += 1;
        }
    }
    drop(deferred_fetched_batch);

    let mut request_shapes: Vec<RequestShape> = Vec::new();
    for mut shape in shapes.finish() {
        if let Some((origin_opt, clean_path)) =
            normalize_and_filter_api_candidate(&shape.path, &entry_origin, &entry_host)
        {
            if let Some(origin) = origin_opt
                && is_valid_api_origin(&origin)
            {
                api_origins.insert(origin);
            }
            shape.path = clean_path;
            record_candidate(
                &mut endpoint_map,
                &shape.method,
                shape.path.clone(),
                format!("ast:{}", shape.operation.as_deref().unwrap_or("call")),
            );
            request_shapes.push(shape);
        }
    }
    for (page_url, page_html) in &pages {
        let forms = extract_html_forms(page_html);
        for shape in html_forms_to_request_shapes(page_url, &forms) {
            if let Some((_, clean_path)) =
                normalize_and_filter_api_candidate(&shape.path, &entry_origin, &entry_host)
            {
                let mut shape = shape;
                shape.path = clean_path.clone();
                record_candidate(
                    &mut endpoint_map,
                    &shape.method,
                    clean_path,
                    "html:form".to_string(),
                );
                request_shapes.push(shape);
            } else if shape.path.starts_with('/') && shape.path.len() > 1 {
                record_candidate(
                    &mut endpoint_map,
                    &shape.method,
                    shape.path.clone(),
                    "html:form".to_string(),
                );
                request_shapes.push(shape);
            }
        }
    }
    for page in &ssr_pages {
        let mut query_keys: BTreeSet<String> = page.extraction.query_keys.iter().cloned().collect();
        if let Ok(parsed) = url::Url::parse(&page.url) {
            for (k, _) in parsed.query_pairs() {
                if !k.is_empty()
                    && k.len() <= 64
                    && k.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                {
                    query_keys.insert(k.into_owned());
                }
            }
        }
        request_shapes.push(ssr_request_shape(&page.path, &query_keys));
    }
    // A bare string is only a guess at `GET`; drop it once a call site shows the real verb.
    let resolved: BTreeSet<String> = request_shapes
        .iter()
        .map(|s| structural_key(&s.path))
        .collect();
    endpoint_map.retain(|(method, path), cand| {
        let is_guess = cand.call_site.ends_with(":string_literal")
            || cand.call_site.ends_with(":template_literal");
        !is_guess
            || !resolved.contains(&structural_key(path))
            || request_shapes
                .iter()
                .any(|s| s.method == *method && structural_key(&s.path) == structural_key(path))
    });
    endpoint_map.retain(|(_, path), _| {
        !opts.exclude_paths.iter().any(|prefix| {
            path.strip_prefix(prefix.trim_end_matches('/'))
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    });

    let endpoints = deduplicate_structural_candidates(endpoint_map.into_values().collect());
    auth_signals.scan_endpoints(&endpoints, &entry_origin);
    let (auth_detected, auth_alternatives) =
        match detect_password_login(&request_shapes, auth_signals.has_bearer_header) {
            Some(login) => {
                let alts = auth_signals.oauth_alternatives();
                (login, alts)
            }
            None => auth_signals.into_auth_flow_and_alternatives("API"),
        };
    crawl_stats.crawl_elapsed_ms =
        u64::try_from(crawl_start.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(WebFrontendReport {
        entry_url: entry_url.to_string(),
        bundles_fetched,
        api_origins: api_origins.into_iter().collect(),
        endpoints,
        request_shapes,
        hydration,
        graphql_operations: graphql_ops.into_iter().collect(),
        auth_detected,
        auth_alternatives,
        crawl_stats,
        ssr_pages,
        challenged_bundles,
        openapi_documents: if crawl_start.elapsed().as_millis()
            >= u128::from(crawl_cfg.max_crawl_duration_ms)
        {
            Vec::new()
        } else {
            discover_openapi_documents(
                fetcher,
                effective_entry_url,
                &entry_origin,
                &pages,
                &html_resp,
                crawl_cfg.max_bundle_bytes,
                remaining_timeout_secs(),
            )
        },
        documented_remotes: collect_documented_remotes(&pages),
    })
}

fn discover_openapi_documents<F: WebFetcher>(
    fetcher: &F,
    entry_url: &str,
    entry_origin: &str,
    pages: &[(String, String)],
    entry_resp: &WebResponse,
    max_bytes: usize,
    timeout_secs: u64,
) -> Vec<DiscoveredOpenApi> {
    let mut urls = BTreeSet::new();
    if looks_like_openapi_document(&entry_resp.body) {
        urls.insert(entry_url.to_string());
    }
    for (page_url, html) in pages {
        for url in extract_openapi_document_urls(page_url, html) {
            urls.insert(url);
        }
    }
    for path in WELL_KNOWN_OPENAPI_PATHS {
        urls.insert(format!("{entry_origin}{path}"));
    }
    let mut docs = Vec::new();
    let mut seen_bodies = BTreeSet::new();
    let mut seen_urls = BTreeSet::new();
    let mut pending: Vec<String> = urls.into_iter().collect();
    let mut hops = 0usize;
    while let Some(url) = pending.pop() {
        if hops >= 12 || docs.len() >= 4 {
            break;
        }
        if !seen_urls.insert(url.clone()) {
            continue;
        }
        hops += 1;
        if looks_like_openapi_document(&entry_resp.body) && url == entry_url {
            if seen_bodies.insert(entry_resp.body.clone()) {
                docs.push(DiscoveredOpenApi {
                    url: entry_url.to_string(),
                    body: entry_resp.body.clone(),
                });
            }
            continue;
        }
        let Ok(resp) = fetcher.fetch(
            &url,
            Some("application/json,application/yaml,text/yaml,text/html;q=0.8,*/*;q=0.5"),
            max_bytes,
            timeout_secs,
        ) else {
            continue;
        };
        if !(200..300).contains(&resp.status) {
            continue;
        }
        if looks_like_openapi_document(&resp.body) {
            if seen_bodies.insert(resp.body.clone()) {
                docs.push(DiscoveredOpenApi {
                    url: if resp.url.is_empty() { url } else { resp.url },
                    body: resp.body,
                });
            }
            continue;
        }
        let nested_base = if resp.url.is_empty() {
            url.as_str()
        } else {
            resp.url.as_str()
        };
        for nested in extract_openapi_document_urls(nested_base, &resp.body) {
            if !pending.iter().any(|u| u == &nested) {
                pending.push(nested);
            }
        }
    }
    docs.sort_by(|a, b| a.url.cmp(&b.url));
    docs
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

/// Extracts all canonicalized 1-hop Vite/Nuxt/Rollup/SvelteKit/Remix dynamic `import(...)`,
/// relative ES `from "..."`, and framework chunk path references from a JS bundle, resolving
/// relative to `bundle_url` and restricting to the first-party host/registrable domain.
///
/// Deduplicates only overlapping regex spans (not distinct reference occurrences) so callers can
/// accurately count deduplicated references prior to fetching.
fn extract_dynamic_chunk_urls_raw(bundle_url: &str, source: &str, entry_host: &str) -> Vec<String> {
    static DYNAMIC_IMPORT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static RELATIVE_FROM_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static FRAMEWORK_CHUNK_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let src_bytes = source.as_bytes();
    let has_js_or_ts_ext = memchr::memchr_iter(b'.', src_bytes).any(|pos| {
        let rest = &src_bytes[pos + 1..];
        rest.starts_with(b"js")
            || rest.starts_with(b"mjs")
            || rest.starts_with(b"ts")
            || rest.starts_with(b"mts")
    });
    if !has_js_or_ts_ext {
        return Vec::new();
    }

    let Ok(base) = url::Url::parse(bundle_url) else {
        return Vec::new();
    };
    let entry_reg = registrable_domain(entry_host);
    let mut out = Vec::new();
    let mut seen_spans: BTreeSet<(usize, usize)> = BTreeSet::new();

    let has_import = memchr::memmem::find(src_bytes, b"import").is_some();
    let has_from = memchr::memmem::find(src_bytes, b"from").is_some();
    let has_framework = memchr::memmem::find(src_bytes, b"/_nuxt/").is_some()
        || memchr::memmem::find(src_bytes, b"/_assets/").is_some()
        || memchr::memmem::find(src_bytes, b"/_app/immutable/").is_some()
        || memchr::memmem::find(src_bytes, b"/assets/").is_some()
        || memchr::memmem::find(src_bytes, b"/build/").is_some();

    let regexes = [
        // Dynamic ES import("./chunk.js"), import('../nodes/1.js'), import(`./route.ts`)
        if has_import {
            DYNAMIC_IMPORT_RE
                .get_or_init(|| {
                    Regex::new(
                        r#"\bimport\s*\(\s*["'`]([^"'`\s()${}]+\.(?:m?js|m?ts)(?:\?[^"'`\s()#]*)?(?:#[^"'`\s()]*)?)["'`]\s*\)"#,
                    )
                    .ok()
                })
                .as_ref()
        } else {
            None
        },
        // Static relative ES imports: from"./chunks/api.js" or from '../chunks/api.ts'
        if has_from {
            RELATIVE_FROM_RE
                .get_or_init(|| {
                    Regex::new(
                        r#"\bfrom\s*["'](\.\.?/[^"'\s]+\.(?:m?js|m?ts)(?:\?[^"'\s#]*)?(?:#[^"'\s]*)?)["']"#,
                    )
                    .ok()
                })
                .as_ref()
        } else {
            None
        },
        // Vite / Nuxt / SvelteKit / Remix absolute chunk paths: "/_nuxt/foo.js", "/assets/bar.ts", "/build/baz.js", "/_app/immutable/..."
        if has_framework {
            FRAMEWORK_CHUNK_RE
                .get_or_init(|| {
                    Regex::new(
                        r#"["'](/(?:_nuxt|_assets|_app/immutable|assets|build)/[A-Za-z0-9_./-]+\.(?:m?js|m?ts)(?:\?[^"'\s#]*)?(?:#[^"'\s]*)?)["']"#,
                    )
                    .ok()
                })
                .as_ref()
        } else {
            None
        },
    ];

    for re in regexes.into_iter().flatten() {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                if !seen_spans.insert((m.start(), m.end())) {
                    continue;
                }
                let raw = m.as_str().trim();
                if raw.is_empty() || raw.len() > 220 || raw.contains("${") {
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
                    || entry_reg
                        .as_ref()
                        .is_some_and(|dom| host_matches_domain(&host_lower, dom));
                if !same_party || is_ignored_script_host(&host_lower) {
                    continue;
                }
                if is_ignored_script_path(resolved.path()) {
                    continue;
                }
                out.push(canonicalize_bundle_url(resolved.as_str()));
            }
        }
    }

    out
}

struct BundleAnalysis {
    filename: String,
    auth_signals: SpaAuthSignals,
    api_origins: BTreeSet<String>,
    graphql_ops: BTreeSet<JsGraphqlOperation>,
    dynamic_chunk_urls: Vec<String>,
    ast_cands: Vec<JsEndpointCandidate>,
    minified_cands: Vec<JsEndpointCandidate>,
    shapes: ShapeCollector,
}

fn analyze_single_bundle(
    bundle_url: &str,
    body: &str,
    entry_origin: &str,
    entry_host: &str,
    discover_chunks: bool,
    allow_intra_parallel: bool,
) -> BundleAnalysis {
    let filename = url::Url::parse(bundle_url)
        .ok()
        .and_then(|u| {
            u.path_segments()
                .and_then(|mut s| s.next_back())
                .map(ToString::to_string)
        })
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "bundle.js".to_string());

    let run_scans = || {
        let mut auth_signals = SpaAuthSignals::default();
        auth_signals.scan_source(body);
        let api_origins = extract_declared_api_origins(body, entry_host);
        let graphql_ops: BTreeSet<JsGraphqlOperation> =
            extract_js_graphql_operations(body).into_iter().collect();
        let dynamic_chunk_urls = if discover_chunks {
            extract_dynamic_chunk_urls_raw(bundle_url, body, entry_host)
        } else {
            Vec::new()
        };
        let minified_cands = extract_minified_bundle_endpoints(body, entry_origin, entry_host);
        (
            auth_signals,
            api_origins,
            graphql_ops,
            dynamic_chunk_urls,
            minified_cands,
        )
    };

    let run_ast = || {
        let mut shapes = ShapeCollector::default();
        let ast_cands = crate::js_ast::with_parsed_js_program(body, &filename, |program| {
            let mut ast = crate::js_ast::AstEndpointExtractor::default();
            shapes.add_program_with_ast(body, program, &mut ast);
            ast.into_candidates()
        })
        .unwrap_or_default();
        (shapes, ast_cands)
    };

    let (
        (auth_signals, api_origins, graphql_ops, dynamic_chunk_urls, minified_cands),
        (shapes, ast_cands),
    ) = if allow_intra_parallel && body.len() >= 512 * 1024 {
        std::thread::scope(|s| {
            let scan_handle = s.spawn(run_scans);
            let ast_res = run_ast();
            let scan_res = scan_handle.join().unwrap_or_else(|_| run_scans());
            (scan_res, ast_res)
        })
    } else {
        (run_scans(), run_ast())
    };

    BundleAnalysis {
        filename,
        auth_signals,
        api_origins,
        graphql_ops,
        dynamic_chunk_urls,
        ast_cands,
        minified_cands,
        shapes,
    }
}

fn analyze_bundle_batch(
    batch: &[(String, String)],
    entry_origin: &str,
    entry_host: &str,
    discover_chunks: bool,
) -> Vec<BundleAnalysis> {
    if batch.is_empty() {
        return Vec::new();
    }
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    if batch.len() == 1 || threads <= 1 {
        let allow_intra = threads > 1;
        return batch
            .iter()
            .map(|(url, body)| {
                analyze_single_bundle(
                    url,
                    body,
                    entry_origin,
                    entry_host,
                    discover_chunks,
                    allow_intra,
                )
            })
            .collect();
    }

    let workers = threads.min(batch.len());
    let chunk_size = batch.len().div_ceil(workers);
    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for slice in batch.chunks(chunk_size) {
            handles.push(s.spawn(move || {
                slice
                    .iter()
                    .map(|(url, body)| {
                        analyze_single_bundle(
                            url,
                            body,
                            entry_origin,
                            entry_host,
                            discover_chunks,
                            false,
                        )
                    })
                    .collect::<Vec<_>>()
            }));
        }
        let mut results = Vec::with_capacity(batch.len());
        for (idx, handle) in handles.into_iter().enumerate() {
            match handle.join() {
                Ok(part) => results.extend(part),
                Err(_) => {
                    let start = idx * chunk_size;
                    let end = (start + chunk_size).min(batch.len());
                    for (url, body) in &batch[start..end] {
                        results.push(analyze_single_bundle(
                            url,
                            body,
                            entry_origin,
                            entry_host,
                            discover_chunks,
                            false,
                        ));
                    }
                }
            }
        }
        results
    })
}

#[derive(Debug, Default)]
struct SpaAuthSignals {
    has_bearer_header: bool,
    has_explicit_oauth_flow: bool,
    has_oauth_endpoint: bool,
    has_google_oauth: bool,
    google_oauth_scopes: BTreeSet<String>,
    has_github_oauth: bool,
    has_microsoft_oauth: bool,
    has_apple_oauth: bool,
    has_discord_oauth: bool,
    has_credentials_include: bool,
    csrf_header: Option<String>,
    login_url: Option<String>,
    has_session_endpoint: bool,
}

impl SpaAuthSignals {
    fn merge(&mut self, other: Self) {
        self.has_bearer_header |= other.has_bearer_header;
        self.has_explicit_oauth_flow |= other.has_explicit_oauth_flow;
        self.has_oauth_endpoint |= other.has_oauth_endpoint;
        self.has_google_oauth |= other.has_google_oauth;
        self.google_oauth_scopes.extend(other.google_oauth_scopes);
        self.has_github_oauth |= other.has_github_oauth;
        self.has_microsoft_oauth |= other.has_microsoft_oauth;
        self.has_apple_oauth |= other.has_apple_oauth;
        self.has_discord_oauth |= other.has_discord_oauth;
        self.has_credentials_include |= other.has_credentials_include;
        if self.csrf_header.is_none() {
            self.csrf_header = other.csrf_header;
        }
        if self.login_url.is_none() {
            self.login_url = other.login_url;
        }
        self.has_session_endpoint |= other.has_session_endpoint;
    }

    fn scan_source(&mut self, source: &str) {
        static BEARER_RE: OnceLock<Option<Regex>> = OnceLock::new();
        static CREDS_RE: OnceLock<Option<Regex>> = OnceLock::new();
        static GOOGLE_SCOPE_RE: OnceLock<Option<Regex>> = OnceLock::new();

        let bytes = source.as_bytes();

        // All 13 OAuth provider URLs share `.com/`; a single AVX2 memmem scan skips all 13 when absent.
        if memchr::memmem::find(bytes, b".com/").is_some() {
            if !self.has_google_oauth
                && (memchr::memmem::find(bytes, b"accounts.google.com/gsi/client").is_some()
                    || memchr::memmem::find(bytes, b"accounts.google.com/o/oauth2").is_some()
                    || memchr::memmem::find(bytes, b"oauth2.googleapis.com/token").is_some()
                    || memchr::memmem::find(bytes, b"apis.google.com/js/platform.js").is_some())
            {
                self.has_google_oauth = true;
            }
            if !self.has_github_oauth
                && (memchr::memmem::find(bytes, b"github.com/login/oauth/authorize").is_some()
                    || memchr::memmem::find(bytes, b"github.com/login/oauth/access_token")
                        .is_some())
            {
                self.has_github_oauth = true;
            }
            if !self.has_microsoft_oauth
                && (memchr::memmem::find(bytes, b"login.microsoftonline.com/").is_some()
                    || memchr::memmem::find(bytes, b"login.live.com/oauth20_authorize").is_some())
            {
                self.has_microsoft_oauth = true;
            }
            if !self.has_apple_oauth
                && (memchr::memmem::find(bytes, b"appleid.apple.com/auth/authorize").is_some()
                    || memchr::memmem::find(bytes, b"appleid.cdn-apple.com/appleauth").is_some())
            {
                self.has_apple_oauth = true;
            }
            if !self.has_discord_oauth
                && (memchr::memmem::find(bytes, b"discord.com/api/oauth2/authorize").is_some()
                    || memchr::memmem::find(bytes, b"discord.com/oauth2/authorize").is_some())
            {
                self.has_discord_oauth = true;
            }
            if memchr::memmem::find(bytes, b"googleapis.com/auth/").is_some()
                && let Some(re) = GOOGLE_SCOPE_RE
                    .get_or_init(|| {
                        Regex::new(r#"https://www\.googleapis\.com/auth/[A-Za-z0-9._-]+"#).ok()
                    })
                    .as_ref()
            {
                self.has_google_oauth = true;
                for m in re.find_iter(source).take(16) {
                    self.google_oauth_scopes.insert(m.as_str().to_string());
                }
            }
        }

        if !self.has_bearer_header {
            let mut saw_bearer = false;
            for pos in memchr::memchr2_iter(b'b', b'B', bytes) {
                if bytes
                    .get(pos..pos + 6)
                    .is_some_and(|w| w.eq_ignore_ascii_case(b"bearer"))
                {
                    saw_bearer = true;
                    break;
                }
            }
            if saw_bearer {
                // Look for explicit `Authorization: Bearer ...` or `"Bearer " + ...` / `` `Bearer ${...}` ``
                let has_bearer = BEARER_RE
                    .get_or_init(|| {
                        Regex::new(
                            r#"(?i)(?:["']?authorization["']?\s*[:=,\]]\s*["'`]\s*bearer\b|\bbearer\s+\$\{|["']bearer\s+["']\s*\+)"#,
                        )
                        .ok()
                    })
                    .as_ref()
                    .is_some_and(|re| re.is_match(source));
                if has_bearer {
                    self.has_bearer_header = true;
                }
            }
        }

        if self.csrf_header.is_none() && memchr::memchr(b'-', bytes).is_some() {
            for pos in memchr::memchr2_iter(b'x', b'X', bytes) {
                if bytes.get(pos + 1) != Some(&b'-') {
                    continue;
                }
                if bytes
                    .get(pos..pos + 12)
                    .is_some_and(|w| w.eq_ignore_ascii_case(b"x-xsrf-token"))
                {
                    self.csrf_header = Some("X-XSRF-TOKEN".to_string());
                    break;
                }
                if bytes
                    .get(pos..pos + 12)
                    .is_some_and(|w| w.eq_ignore_ascii_case(b"x-csrf-token"))
                {
                    self.csrf_header = Some("X-CSRF-Token".to_string());
                    break;
                }
                if bytes
                    .get(pos..pos + 11)
                    .is_some_and(|w| w.eq_ignore_ascii_case(b"x-csrftoken"))
                {
                    self.csrf_header = Some("X-CSRFToken".to_string());
                    break;
                }
            }
        }

        if !self.has_credentials_include && memchr::memmem::find(bytes, b"redentials").is_some() {
            let has_creds = CREDS_RE
                .get_or_init(|| {
                    Regex::new(
                        r#"(?:credentials\s*:\s*["']include["']|\bwithCredentials\s*[:=]\s*true\b)"#,
                    )
                    .ok()
                })
                .as_ref()
                .is_some_and(|re| re.is_match(source));
            if has_creds {
                self.has_credentials_include = true;
            }
        }
    }

    fn scan_endpoints(&mut self, endpoints: &[JsEndpointCandidate], entry_origin: &str) {
        for ep in endpoints {
            let lower = ep.path.to_ascii_lowercase();
            if lower.contains("/oauth/authorize")
                || lower.contains("/oauth/token")
                || lower.contains("/oauth2/authorize")
                || lower.contains("/oauth2/token")
            {
                self.has_explicit_oauth_flow = true;
                self.has_oauth_endpoint = true;
            } else if lower.contains("/oauth/")
                || lower.contains("/oauth2/")
                || lower == "/auth/token"
            {
                self.has_oauth_endpoint = true;
            }

            let is_logout_path = lower.ends_with("/logout")
                || lower.contains("/logout/")
                || lower.ends_with("/signout")
                || lower.contains("/signout/")
                || lower.ends_with("/sign-out")
                || lower.contains("/sign-out/")
                || lower.ends_with("/log-out")
                || lower.contains("/log-out/");

            if lower.starts_with("/auth/")
                || lower.contains("/account/login")
                || lower.contains("/api/private/session")
                || lower.ends_with("/session")
                || lower.ends_with("/get-session")
                || lower.contains("/auth/get-session")
                || lower.ends_with("/login")
                || lower.contains("/login/")
                || lower == "/api/v1/me"
                || lower == "/api/me"
            {
                self.has_session_endpoint = true;
                if !is_logout_path
                    && self.login_url.is_none()
                    && (lower.contains("/login") || lower.starts_with("/auth/"))
                {
                    self.login_url = Some(format!("{entry_origin}{}", ep.path));
                }
            }
        }
    }

    fn oauth_alternatives(&self) -> Vec<AuthFlow> {
        let mut out = Vec::new();
        if self.has_google_oauth {
            let scopes = if self.google_oauth_scopes.is_empty() {
                vec![
                    "openid".to_string(),
                    "email".to_string(),
                    "profile".to_string(),
                ]
            } else {
                self.google_oauth_scopes.iter().take(16).cloned().collect()
            };
            out.push(AuthFlow::OAuth2Pkce {
                authorize_url: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
                token_url: "https://oauth2.googleapis.com/token".to_string(),
                scopes,
            });
        }
        if self.has_github_oauth {
            out.push(AuthFlow::OAuth2Pkce {
                authorize_url: "https://github.com/login/oauth/authorize".to_string(),
                token_url: "https://github.com/login/oauth/access_token".to_string(),
                scopes: vec!["read:user".to_string(), "user:email".to_string()],
            });
        }
        if self.has_microsoft_oauth {
            out.push(AuthFlow::OAuth2Pkce {
                authorize_url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
                    .to_string(),
                token_url: "https://login.microsoftonline.com/common/oauth2/v2.0/token".to_string(),
                scopes: vec![
                    "openid".to_string(),
                    "email".to_string(),
                    "profile".to_string(),
                ],
            });
        }
        if self.has_apple_oauth {
            out.push(AuthFlow::OAuth2Pkce {
                authorize_url: "https://appleid.apple.com/auth/authorize".to_string(),
                token_url: "https://appleid.apple.com/auth/token".to_string(),
                scopes: vec!["name".to_string(), "email".to_string()],
            });
        }
        if self.has_discord_oauth {
            out.push(AuthFlow::OAuth2Pkce {
                authorize_url: "https://discord.com/api/oauth2/authorize".to_string(),
                token_url: "https://discord.com/api/oauth2/token".to_string(),
                scopes: vec!["identify".to_string(), "email".to_string()],
            });
        }
        out
    }

    fn into_auth_flow_and_alternatives(self, env_prefix: &str) -> (AuthFlow, Vec<AuthFlow>) {
        let mut oauth_alts = self.oauth_alternatives();
        if self.has_bearer_header || self.has_explicit_oauth_flow {
            return (
                AuthFlow::BearerToken {
                    env_var: format!("{env_prefix}_TOKEN"),
                    refresh_url: None,
                },
                oauth_alts,
            );
        }
        if self.csrf_header.is_some() || self.has_credentials_include || self.has_session_endpoint {
            return (
                AuthFlow::BrowserSession {
                    login_url: self.login_url.unwrap_or_default(),
                    cookie_names: vec!["session".to_string()],
                    csrf_header: self.csrf_header,
                },
                oauth_alts,
            );
        }
        if !oauth_alts.is_empty() {
            let primary = oauth_alts.remove(0);
            return (primary, oauth_alts);
        }
        if self.has_oauth_endpoint {
            return (
                AuthFlow::BearerToken {
                    env_var: format!("{env_prefix}_TOKEN"),
                    refresh_url: None,
                },
                Vec::new(),
            );
        }
        (AuthFlow::None, Vec::new())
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
    matches!(parsed.scheme(), "http" | "https" | "ws" | "wss")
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
    static DECLARED_ORIGIN_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let mut origins = BTreeSet::new();
    if memchr::memmem::find(source.as_bytes(), b"://").is_none() {
        return origins;
    }
    let Some(base_dom) = registrable_domain(entry_host) else {
        return origins;
    };
    let Some(re) = DECLARED_ORIGIN_RE
        .get_or_init(|| {
            Regex::new(r#"(?:https?|wss?)://(?:api|graphql|ws|[a-z0-9-]+-api)\.[A-Za-z0-9.-]+(?::[0-9]+)?"#)
                .ok()
        })
        .as_ref()
    else {
        return origins;
    };
    for m in re.find_iter(source) {
        if let Ok(parsed) = url::Url::parse(m.as_str())
            && let Some(host) = parsed.host_str()
        {
            let lower = host.to_ascii_lowercase();
            let serialized = parsed.origin().ascii_serialization();
            if is_valid_api_origin(&serialized)
                && !is_noisy_host(&lower, entry_host)
                && host_matches_domain(&lower, &base_dom)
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
            let has_lower_word =
                name.len() >= 3 && name.chars().all(|c| c.is_ascii_lowercase() || c == '_');
            len_score + if has_lower_word { 10 } else { 0 }
        })
        .sum()
}

fn record_candidate(
    map: &mut BTreeMap<(String, String), JsEndpointCandidate>,
    method: &str,
    path: String,
    call_site: String,
) {
    let norm_method = match method.trim().to_ascii_uppercase().as_str() {
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "WS" => "WS",
        "SSE" => "SSE",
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

fn push_trpc_or_plain_candidate(
    out: &mut Vec<JsEndpointCandidate>,
    method: &str,
    path: String,
    call_site: &str,
) {
    // Handle batched tRPC paths like `/api/trpc/user.list,post.list` or `/trpc/a.b,c.d`.
    for prefix in ["/api/trpc/", "/trpc/"] {
        if let Some(rest) = path.strip_prefix(prefix)
            && rest.contains(',')
        {
            for proc_name in rest.split(',') {
                let proc_trimmed = proc_name.trim();
                if !proc_trimmed.is_empty() {
                    out.push(JsEndpointCandidate {
                        method: method.to_string(),
                        path: format!("{prefix}{proc_trimmed}"),
                        call_site: call_site.to_string(),
                    });
                }
            }
            return;
        }
    }
    out.push(JsEndpointCandidate {
        method: method.to_string(),
        path,
        call_site: call_site.to_string(),
    });
}

/// Matches the leading API prefix after `/` (`api`, `v[0-9]+`, `graphql`, `trpc`, optional `xrpc`, `_next/data`),
/// returning the byte index immediately after the matched prefix.
fn match_api_prefix(bytes: &[u8], after_slash: usize, allow_xrpc: bool) -> Option<usize> {
    let rest = bytes.get(after_slash..)?;
    if rest.starts_with(b"api") {
        return Some(after_slash + 3);
    }
    if rest.starts_with(b"v") && rest.len() >= 2 && rest[1].is_ascii_digit() {
        let mut idx = after_slash + 2;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        return Some(idx);
    }
    if rest.starts_with(b"graphql") {
        return Some(after_slash + 7);
    }
    if rest.starts_with(b"trpc") {
        return Some(after_slash + 4);
    }
    if allow_xrpc && rest.starts_with(b"xrpc") {
        return Some(after_slash + 4);
    }
    if rest.starts_with(b"_next/data") {
        return Some(after_slash + 10);
    }
    None
}

#[inline]
fn is_quoted_api_seg_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b',' | b':' | b'{' | b'}' | b'-')
}

/// Minified-bundle fallback extractor handling `fetch`, `XMLHttpRequest.open`, quoted/template
/// `/api/...`, `/v1/...`, `/graphql`, `/trpc/...`, `/_next/data/...`, SvelteKit `/__data.json`,
/// WebSocket/EventSource URLs, and cross-origin `https://api.<site>/...`.
fn extract_minified_bundle_endpoints(
    source: &str,
    entry_origin: &str,
    entry_host: &str,
) -> Vec<JsEndpointCandidate> {
    static XHR_OPEN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SVELTEKIT_DATA_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static ABS_API_URL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CROSS_ORIGIN_API_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static WS_URL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static NEW_WS_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static NEW_SSE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static ATPROTO_NSID_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let src_bytes = source.as_bytes();
    let has_dot = memchr::memchr(b'.', src_bytes).is_some();
    let mut out = Vec::new();

    // 1. XMLHttpRequest.open("METHOD", "/path" or `template`)
    if has_dot
        && memchr::memmem::find(src_bytes, b".open(").is_some()
        && let Some(re) = XHR_OPEN_RE
            .get_or_init(|| {
                Regex::new(
                    r#"\.open\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD)["']\s*,\s*["'`]([^"'`\r\n]+)["'`]"#,
                )
                .ok()
            })
            .as_ref()
    {
        for cap in re.captures_iter(source) {
            if let (Some(m), Some(p)) = (cap.get(1), cap.get(2)) {
                let raw_p = p.as_str();
                if (2..=200).contains(&raw_p.len()) {
                    out.push(JsEndpointCandidate {
                        method: m.as_str().to_ascii_uppercase(),
                        path: normalize_template_placeholders(raw_p),
                        call_site: "xhr.open".to_string(),
                    });
                }
            }
        }
    }

    // 2 & 3. Single-pass AVX2 memchr3 scan for quoted relative API paths ("/api/...", '/v1/...', etc.)
    //        and template literal API paths (`/api/v1/crates/${name}/versions`), deduplicating
    //        repeated raw literals before any normalization or String allocation.
    {
        let mut seen_quoted: crate::js_ast::FxHashSet<&str> = crate::js_ast::FxHashSet::default();
        let mut seen_template: crate::js_ast::FxHashSet<&str> = crate::js_ast::FxHashSet::default();
        let mut cursor = 0usize;
        while let Some(rel) = memchr::memchr3(b'"', b'\'', b'`', &src_bytes[cursor..]) {
            let start = cursor + rel;
            let slash_pos = start + 1;
            if src_bytes.get(slash_pos) != Some(&b'/') {
                cursor = slash_pos;
                continue;
            }
            if src_bytes[start] == b'`' {
                // Template literal starting with `` `/ ``
                if let Some(after_prefix) = match_api_prefix(src_bytes, slash_pos + 1, false) {
                    let end_opt = if src_bytes.get(after_prefix) == Some(&b'`') {
                        Some(after_prefix)
                    } else if src_bytes.get(after_prefix) == Some(&b'/') {
                        let scan_from = after_prefix + 1;
                        memchr::memchr3(b'`', b'\r', b'\n', &src_bytes[scan_from..]).and_then(
                            |rel_end| {
                                let end = scan_from + rel_end;
                                (rel_end >= 1 && src_bytes[end] == b'`').then_some(end)
                            },
                        )
                    } else {
                        None
                    };
                    if let Some(end) = end_opt {
                        let raw_m = &source[slash_pos..end];
                        if raw_m.len() <= 220 && seen_template.insert(raw_m) {
                            let normalized = normalize_template_placeholders(raw_m);
                            let method = infer_default_web_method(&normalized);
                            push_trpc_or_plain_candidate(
                                &mut out,
                                method,
                                normalized,
                                "template_literal",
                            );
                        }
                        cursor = end + 1;
                        continue;
                    }
                }
            } else {
                // Quoted path starting with `"/` or `'/`
                if let Some(after_prefix) = match_api_prefix(src_bytes, slash_pos + 1, true) {
                    let mut idx = after_prefix;
                    let mut valid = true;
                    while idx < src_bytes.len() && src_bytes[idx] == b'/' {
                        idx += 1;
                        let seg_start = idx;
                        while idx < src_bytes.len() && is_quoted_api_seg_byte(src_bytes[idx]) {
                            idx += 1;
                        }
                        if idx == seg_start {
                            valid = false;
                            break;
                        }
                    }
                    if valid && src_bytes.get(idx) == Some(&src_bytes[start]) {
                        let raw_path = &source[slash_pos..idx];
                        if raw_path.len() <= 220 && seen_quoted.insert(raw_path) {
                            let method = infer_default_web_method(raw_path);
                            push_trpc_or_plain_candidate(
                                &mut out,
                                method,
                                raw_path.to_string(),
                                "string_literal",
                            );
                        }
                        cursor = idx + 1;
                        continue;
                    }
                }
            }
            cursor = start + 2;
        }
    }

    // 2b. ATProto / Bluesky XRPC NSIDs (`app.bsky.*`, `com.atproto.*`, `chat.bsky.*`) -> `/xrpc/<nsid>`
    if has_dot
        && (memchr::memmem::find(src_bytes, b".bsky.").is_some()
            || memchr::memmem::find(src_bytes, b".atproto.").is_some())
        && let Some(re) = ATPROTO_NSID_RE
            .get_or_init(|| {
                Regex::new(r#"["']((?:app\.bsky|com\.atproto|chat\.bsky)\.[a-z][a-z0-9]*\.[a-zA-Z][a-zA-Z0-9]*)["']"#)
                    .ok()
            })
            .as_ref()
    {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let nsid = m.as_str();
                let leaf = nsid.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                let method = if leaf.starts_with("create")
                    || leaf.starts_with("delete")
                    || leaf.starts_with("update")
                    || leaf.starts_with("put")
                    || leaf.starts_with("send")
                    || leaf.starts_with("mute")
                    || leaf.starts_with("unmute")
                    || leaf.starts_with("upload")
                    || leaf.starts_with("refresh")
                    || leaf.starts_with("revoke")
                {
                    "POST"
                } else {
                    "GET"
                };
                out.push(JsEndpointCandidate {
                    method: method.to_string(),
                    path: format!("/xrpc/{nsid}"),
                    call_site: "atproto-xrpc".to_string(),
                });
            }
        }
    }

    // 3b. SvelteKit `/__data.json` data routes (quoted or template literal)
    if has_dot
        && memchr::memmem::find(src_bytes, b"__data.json").is_some()
        && let Some(re) = SVELTEKIT_DATA_RE
            .get_or_init(|| {
                Regex::new(r#"["'`]((?:/[A-Za-z0-9_.:{}$-]+)*/__data\.json)["'`]"#).ok()
            })
            .as_ref()
    {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let raw_m = m.as_str();
                if raw_m.len() <= 220 {
                    let normalized = normalize_template_placeholders(raw_m);
                    out.push(JsEndpointCandidate {
                        method: "GET".to_string(),
                        path: normalized,
                        call_site: "sveltekit_data".to_string(),
                    });
                }
            }
        }
    }

    // 4. Cross-origin or same-origin absolute API URLs:
    //    https://api.<site>/..., https://<host>/api/..., https://<host>/v1/..., https://<host>/graphql, https://<host>/trpc/...
    let has_scheme = memchr::memmem::find(src_bytes, b"://").is_some();
    if has_scheme
        && let Some(re) = ABS_API_URL_RE
            .get_or_init(|| {
                Regex::new(
                    r#"["'`](https?://[A-Za-z0-9.-]+(?::[0-9]+)?/(?:api|v[0-9]+|graphql|trpc|[A-Za-z0-9_.-]+/api)(?:/[^"'`\s\r\n]+)?)["'`]"#,
                )
                .ok()
            })
            .as_ref()
    {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let raw_m = m.as_str();
                if raw_m.len() <= 240 {
                    let raw = normalize_template_placeholders(raw_m);
                    if is_plausible_api_origin_url(&raw, entry_origin, entry_host) {
                        let method = infer_default_web_method(&raw);
                        out.push(JsEndpointCandidate {
                            method: method.to_string(),
                            path: raw,
                            call_site: "absolute_url".to_string(),
                        });
                    }
                }
            }
        }
    }

    // 5. Cross-origin `https://api.<registrable-domain>/...` even without `/api/` prefix.
    if has_scheme
        && memchr::memmem::find(src_bytes, b"://api.").is_some()
        && let Some(base_domain) = registrable_domain(entry_host)
        && let Some(re) = CROSS_ORIGIN_API_RE
            .get_or_init(|| {
                Regex::new(
                    r#"["'`](https?://api\.[A-Za-z0-9.-]+(?::[0-9]+)?/[A-Za-z0-9_./:${}-]+)["'`]"#,
                )
                .ok()
            })
            .as_ref()
    {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let raw_m = m.as_str();
                if raw_m.len() <= 240 {
                    let raw = normalize_template_placeholders(raw_m);
                    if let Ok(u) = url::Url::parse(&raw)
                        && let Some(h) = u.host_str()
                        && host_matches_domain(&h.to_ascii_lowercase(), &base_domain)
                    {
                        let method = infer_default_web_method(&raw);
                        out.push(JsEndpointCandidate {
                            method: method.to_string(),
                            path: raw,
                            call_site: "cross_origin_api".to_string(),
                        });
                    }
                }
            }
        }
    }

    // 6. WebSocket (`ws://`, `wss://`) URLs and `new WebSocket(...)` / `new EventSource(...)` fallbacks.
    if has_scheme
        && (memchr::memmem::find(src_bytes, b"ws://").is_some()
            || memchr::memmem::find(src_bytes, b"wss://").is_some())
        && let Some(re) = WS_URL_RE
            .get_or_init(|| {
                Regex::new(r#"["'`](wss?://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[^"'`\s\r\n]*)?)["'`]"#)
                    .ok()
            })
            .as_ref()
    {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let raw_m = m.as_str();
                if raw_m.len() <= 240 {
                    let raw = normalize_template_placeholders(raw_m);
                    if is_plausible_api_origin_url(&raw, entry_origin, entry_host) {
                        out.push(JsEndpointCandidate {
                            method: "WS".to_string(),
                            path: raw,
                            call_site: "websocket_url".to_string(),
                        });
                    }
                }
            }
        }
    }
    if memchr::memmem::find(src_bytes, b"WebSocket").is_some()
        && let Some(re) = NEW_WS_RE
            .get_or_init(|| {
                Regex::new(r#"\bnew\s+(?:(?:window|globalThis)\.)?WebSocket\s*\(\s*["'`]([^"'`\r\n]+)["'`]"#).ok()
            })
            .as_ref()
    {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let raw_m = m.as_str();
                if (2..=220).contains(&raw_m.len()) {
                    out.push(JsEndpointCandidate {
                        method: "WS".to_string(),
                        path: normalize_template_placeholders(raw_m),
                        call_site: "new WebSocket".to_string(),
                    });
                }
            }
        }
    }
    if memchr::memmem::find(src_bytes, b"EventSource").is_some()
        && let Some(re) = NEW_SSE_RE
            .get_or_init(|| {
                Regex::new(r#"\bnew\s+(?:(?:window|globalThis)\.)?EventSource\s*\(\s*["'`]([^"'`\r\n]+)["'`]"#).ok()
            })
            .as_ref()
    {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                let raw_m = m.as_str();
                if (2..=220).contains(&raw_m.len()) {
                    out.push(JsEndpointCandidate {
                        method: "SSE".to_string(),
                        path: normalize_template_placeholders(raw_m),
                        call_site: "new EventSource".to_string(),
                    });
                }
            }
        }
    }

    out
}

fn normalize_template_placeholders(raw: &str) -> String {
    // Cut the query string, but not at a `?` inside `${a?.id}`.
    let mut in_expr = false;
    let cut = raw
        .char_indices()
        .find(|&(i, c)| {
            match c {
                '{' if raw[..i].ends_with('$') => in_expr = true,
                '}' => in_expr = false,
                _ => {}
            }
            !in_expr && matches!(c, '?' | '#')
        })
        .map_or(raw.len(), |(i, _)| i);
    let no_query = raw[..cut].trim();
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
        let param_name =
            if cleaned.is_empty() || cleaned.chars().next().is_some_and(|c| c.is_ascii_digit()) {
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
        Some(format!(
            "{}.{}",
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        ))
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

fn is_same_site_as_entry(host_lower: &str, entry_host: &str) -> bool {
    let entry_lower = entry_host.to_ascii_lowercase();
    if entry_lower.is_empty() {
        return false;
    }
    if host_lower == entry_lower {
        return true;
    }
    registrable_domain(&entry_lower).is_some_and(|dom| host_matches_domain(host_lower, &dom))
}

fn is_static_asset_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let label = lower.split('.').next().unwrap_or("");
    (label.starts_with("pic") && label.as_bytes().get(3).is_some_and(u8::is_ascii_digit))
        || label.starts_with("img")
        || label.starts_with("image")
        || matches!(
            label,
            "static" | "assets" | "cdn" | "media" | "images" | "img" | "image"
        )
        || lower.starts_with("assets-")
        || lower.starts_with("assets.")
}

fn is_opaque_cms_document_path(path: &str) -> bool {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() != 2 {
        return false;
    }
    let ver = segs[0];
    if ver.len() != 2 || !ver.starts_with('v') || !ver.as_bytes()[1].is_ascii_digit() {
        return false;
    }
    let id = segs[1];
    id.len() >= 20
        && id.len() <= 28
        && id.chars().all(|c| c.is_ascii_alphanumeric())
        && id.chars().any(|c| c.is_ascii_uppercase())
        && id.chars().any(|c| c.is_ascii_lowercase())
        && id.chars().any(|c| c.is_ascii_digit())
}

fn normalize_ssr_page_path(
    path: &str,
    entry_origin: &str,
    entry_host: &str,
) -> Option<(Option<String>, String)> {
    let clean = if path.is_empty() { "/" } else { path };
    if clean == "/" {
        return Some((None, "/".to_string()));
    }
    // SSR HTML routes are public pages, not `/api/` prefixes; keep the observed path.
    if !clean.starts_with('/')
        || clean.contains("//")
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
    {
        return normalize_and_filter_api_candidate(clean, entry_origin, entry_host);
    }
    if clean.starts_with("/_next/") || clean.starts_with("/_not-found") {
        return None;
    }
    Some((None, clean.trim_end_matches('/').to_string()))
}

fn ssr_html_exchange(page: &SsrPageCapture) -> WireExchange {
    WireExchange {
        id: format!("ssr_{}", page.path.replace('/', "_")),
        evidence_id: None,
        captured_at: None,
        request: WireRequest {
            method: "GET".to_string(),
            url: page.url.clone(),
            protocol: TransportProtocol::Http11,
            headers: vec![OrderedHeader {
                name: "accept".to_string(),
                value: "text/html".to_string(),
            }],
            content_encoding: ContentEncoding::Identity,
            body: WireBody::Empty,
        },
        response: WireResponse {
            status: 200,
            protocol: TransportProtocol::Http11,
            headers: vec![OrderedHeader {
                name: "content-type".to_string(),
                value: "text/html; charset=utf-8".to_string(),
            }],
            content_encoding: ContentEncoding::Identity,
            body: WireBody::Text {
                media_type: Some("text/html".to_string()),
                text: page.html.clone(),
            },
            stream_frames: Vec::new(),
        },
        redactions: Vec::new(),
        volatile_pointers: Vec::new(),
    }
}

fn ssr_request_shape(path: &str, query_keys: &BTreeSet<String>) -> RequestShape {
    RequestShape {
        method: "GET".to_string(),
        path: path.to_string(),
        operation: Some("ssr_page".to_string()),
        query: query_keys
            .iter()
            .take(32)
            .map(|name| crate::js_shapes::FieldShape {
                name: name.clone(),
                ty: crate::js_shapes::FieldType::String,
                required: false,
                constant: None,
            })
            .collect(),
        body: Vec::new(),
        sends_json: false,
        multipart: false,
    }
}

fn is_noisy_host(host: &str, entry_host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let noisy_prefix = lower.starts_with("analytics.")
        || lower.starts_with("telemetry.")
        || lower.starts_with("metrics.")
        || lower.starts_with("tracking.")
        || lower.starts_with("ads.")
        || lower.starts_with("ad.");
    if noisy_prefix {
        return true;
    }
    // Never filter the target site itself (or its first-party subdomains) via NOISY_URL_HOSTS.
    if is_same_site_as_entry(&lower, entry_host) {
        return false;
    }
    is_ignored_script_host(&lower)
        || NOISY_URL_HOSTS
            .iter()
            .any(|h| host_matches_domain(&lower, h))
}

fn is_docs_placeholder_segment(seg: &str) -> bool {
    // SCREAMING_SNAKE_CASE documentation placeholders such as `RECORD_ID`, `USER_ID`, `API_KEY`.
    let bytes = seg.as_bytes();
    if bytes.len() >= 4
        && bytes.contains(&b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        && bytes.iter().any(u8::is_ascii_uppercase)
    {
        return true;
    }
    seg.eq_ignore_ascii_case("myapp")
        || seg.eq_ignore_ascii_case("my-app")
        || seg.eq_ignore_ascii_case("my_app")
        || seg.eq_ignore_ascii_case("your-app")
        || seg.eq_ignore_ascii_case("your_app")
        || seg.eq_ignore_ascii_case("your-domain")
        || seg.eq_ignore_ascii_case("your_domain")
        || seg.eq_ignore_ascii_case("your-project")
        || seg.eq_ignore_ascii_case("your_project")
        || seg.eq_ignore_ascii_case("your-org")
        || seg.eq_ignore_ascii_case("your_org")
        || seg.eq_ignore_ascii_case("placeholder")
}

fn is_plausible_api_origin_url(raw: &str, entry_origin: &str, entry_host: &str) -> bool {
    let authority_part = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .or_else(|| raw.strip_prefix("wss://"))
        .or_else(|| raw.strip_prefix("ws://"))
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
    if is_noisy_host(host, entry_host) || is_static_asset_host(host) {
        return false;
    }
    if origin == entry_origin {
        return true;
    }
    let lower_host = host.to_ascii_lowercase();
    if let Some(base_dom) = registrable_domain(entry_host)
        && host_matches_domain(&lower_host, &base_dom)
    {
        return true;
    }
    if matches!(u.scheme(), "ws" | "wss") {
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

/// Infers `POST` for GraphQL and mutating auth/action leaf paths when no explicit HTTP method
/// was captured from a JS bundle literal.
fn infer_default_web_method(path: &str) -> &'static str {
    let clean = path
        .split(['?', '#'])
        .next()
        .unwrap_or(path)
        .trim_end_matches('/');
    let leaf = clean.rsplit('/').next().unwrap_or("");
    if leaf.eq_ignore_ascii_case("graphql")
        || leaf.eq_ignore_ascii_case("logout")
        || leaf.eq_ignore_ascii_case("sign-out")
        || leaf.eq_ignore_ascii_case("subscribe")
        || leaf.eq_ignore_ascii_case("confirm")
        || leaf.eq_ignore_ascii_case("ingest")
        || leaf.eq_ignore_ascii_case("feedback")
        || leaf.eq_ignore_ascii_case("extend")
    {
        "POST"
    } else {
        "GET"
    }
}

/// Returns `true` for 1-letter minified identifiers (`e`, `t`, `n`) and 2-char minified
/// bundle identifiers matching `^[A-Z][0-9]$` (e.g. `C4`).
fn is_minified_param_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (bytes.len() == 1 && bytes[0].is_ascii_alphabetic())
        || (bytes.len() == 2 && bytes[0].is_ascii_uppercase() && bytes[1].is_ascii_digit())
        // Placeholder for an expression that has no name of its own.
        || name == "param"
}

fn semantic_param_name_for_minified(normalized_segments: &[String]) -> String {
    let parent = normalized_segments
        .iter()
        .rev()
        .find(|s| {
            !s.starts_with('{')
                && !matches!(
                    s.to_ascii_lowercase().as_str(),
                    "api" | "ws" | "js" | "rest"
                )
                && !(s.starts_with('v')
                    && s.len() > 1
                    && s[1..].chars().all(|c| c.is_ascii_digit()))
        })
        .map_or_else(|| "item".to_string(), |s| singularize_parent_noun(s));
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
/// `true` for UUIDs and hex ids of 16 or more digits.
fn is_resource_id_literal(seg: &str) -> bool {
    let hex = seg.chars().filter(char::is_ascii_hexdigit).count();
    let dashes = seg.matches('-').count();
    let is_uuid = seg.len() == 36 && dashes == 4 && hex == 32;
    let is_long_hex =
        seg.len() >= 16 && hex == seg.len() && seg.chars().any(|c| c.is_ascii_digit());
    is_uuid || is_long_hex
}

/// Field names that hold text, so `--username 12345` stays a string when the bundle gives no type.
fn is_text_field_name(leaf: &str) -> bool {
    let flag = to_kebab_flag(leaf);
    let last = flag.rsplit('-').next().unwrap_or_default();
    matches!(
        last,
        "name"
            | "username"
            | "email"
            | "message"
            | "content"
            | "description"
            | "text"
            | "title"
            | "code"
            | "comment"
            | "note"
            | "notes"
            | "caption"
            | "url"
            | "country"
            | "confirm"
            | "phone"
            | "reason"
    )
}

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

    let is_ws_scheme = without_query.starts_with("ws://") || without_query.starts_with("wss://");
    let (origin_opt, raw_path): (Option<String>, Cow<'_, str>) = if without_query
        .starts_with("http://")
        || without_query.starts_with("https://")
        || is_ws_scheme
    {
        if !is_plausible_api_origin_url(without_query, entry_origin, entry_host) {
            return None;
        }
        let parsed = url::Url::parse(without_query).ok()?;
        let host = parsed.host_str()?;
        if is_noisy_host(host, entry_host) || is_static_asset_host(host) {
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
        (Some(origin), Cow::Owned(unescaped_path))
    } else if without_query.starts_with('/') {
        (None, Cow::Borrowed(without_query))
    } else {
        return None;
    };

    // Collapse duplicate slashes and trim trailing slash (except root).
    let clean: Cow<'_, str> = if raw_path.contains("//") {
        let mut s = String::with_capacity(raw_path.len());
        let mut prev_slash = false;
        for ch in raw_path.chars() {
            if ch == '/' {
                if !prev_slash {
                    s.push(ch);
                }
                prev_slash = true;
            } else {
                s.push(ch);
                prev_slash = false;
            }
        }
        while s.len() > 1 && s.ends_with('/') {
            s.pop();
        }
        Cow::Owned(s)
    } else {
        let trimmed_slash = raw_path.trim_end_matches('/');
        if trimmed_slash.is_empty() {
            Cow::Borrowed("/")
        } else if trimmed_slash.len() == raw_path.len() {
            raw_path
        } else {
            Cow::Owned(trimmed_slash.to_string())
        }
    };

    if clean == "/" || clean.len() < 2 {
        if is_ws_scheme && clean == "/" {
            return Some((origin_opt, "/".to_string()));
        }
        return None;
    }

    // Reject paths with whitespace or non-URL characters (except `{}` and `:` for params).
    if !clean.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.' | b'{' | b'}' | b':')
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
        || lower.starts_with("/_not-found")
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
        "/api"
            | "/api/v1"
            | "/api/v2"
            | "/api/v3"
            | "/v1"
            | "/v2"
            | "/v3"
            | "/_next/data"
            | "/api/trpc"
            | "/trpc"
    ) {
        return None;
    }
    if lower.starts_with("/_next/data/") {
        let seg_count = lower.split('/').filter(|s| !s.is_empty()).count();
        if seg_count <= 3 && lower.ends_with('}') {
            return None;
        }
    }
    if is_opaque_cms_document_path(&lower) {
        return None;
    }

    // Normalize `:param` segments into `{param}`, ensure balanced braces, filter obvious docs
    // placeholder segments (e.g. `/RECORD_ID`, `/api/myapp`), and replace 1-letter (`{e}`, `{t}`)
    // or 2-char `^[A-Z][0-9]$` (`{C4}`) minified parameter names with semantic `{<parent>_id}`.
    let mut normalized_segments = Vec::new();
    for seg in clean.split('/').filter(|s| !s.is_empty()) {
        if is_docs_placeholder_segment(seg) {
            return None;
        }
        if let Some(colon_param) = seg.strip_prefix(':')
            && !colon_param.is_empty()
            && colon_param
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            let param_name = if is_minified_param_name(colon_param) {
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
                let param_name = if is_minified_param_name(&clean_param) {
                    semantic_param_name_for_minified(&normalized_segments)
                } else {
                    clean_param
                };
                normalized_segments.push(format!("{{{param_name}}}"));
            } else {
                return None;
            }
        } else if !normalized_segments.is_empty() && is_resource_id_literal(seg) {
            // A hardcoded record id is one instance of a parameterized route.
            let param_name = semantic_param_name_for_minified(&normalized_segments);
            normalized_segments.push(format!("{{{param_name}}}"));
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
    "--plain",
    "--no-color",
    "--images",
    "--kitty-images",
    "--cookie-jar",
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
    let raw_verb = if matches!(method, "WS" | "SSE") && raw_verb == "call" {
        "stream"
    } else {
        raw_verb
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
                default: None,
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

fn detect_password_login(shapes: &[RequestShape], bearer: bool) -> Option<AuthFlow> {
    shapes.iter().find_map(|shape| {
        let (username, password) = login_fields(shape)?;
        Some(AuthFlow::PasswordLogin {
            login_path: shape.path.clone(),
            username_field: username.name.clone(),
            password_field: password.name.clone(),
            password_md5: password.ty == FieldType::Md5,
            static_fields: login_constants(shape),
            bearer,
            form_urlencoded: !shape.sends_json && !shape.multipart,
        })
    })
}

/// Converts recovered request fields into CLI parameters, appending to `params`.
fn append_shape_params(shape: &RequestShape, params: &mut Vec<ParamSpec>) {
    // Whole documents first, then parents before children, so specific flags win.
    let mut body: Vec<&FieldShape> = shape.body.iter().collect();
    body.sort_by_key(|f| f.name.matches('/').count());
    let fields = shape
        .query
        .iter()
        .map(|f| (f, ParamLocation::Query))
        .chain(body.into_iter().map(|f| (f, ParamLocation::Body)));
    for (field, location) in fields {
        let in_body = location == ParamLocation::Body;
        let segments: Vec<String> = field
            .name
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| s.replace("~1", "/").replace("~0", "~"))
            .collect();
        let leaf = if in_body {
            segments.last().cloned().unwrap_or_default()
        } else {
            field.name.clone()
        };

        let is_password = in_body && is_password_name(&leaf);
        if is_password || (in_body && leaf.to_ascii_lowercase().ends_with("token")) {
            let kind = if is_password { "password" } else { "token" };
            params.push(match &field.constant {
                Some(value) => ParamSpec {
                    name: field.name.clone(),
                    cli_flag: format!("--{kind}-stdin"),
                    location,
                    param_type: "const".to_string(),
                    required: false,
                    description: None,
                    default: Some(value.clone()),
                },
                None => ParamSpec {
                    name: field.name.clone(),
                    cli_flag: format!("--{kind}-stdin"),
                    location,
                    param_type: if field.ty == FieldType::Md5 {
                        "secret_md5"
                    } else {
                        "secret"
                    }
                    .to_string(),
                    required: field.required,
                    description: Some(format!("Read the {kind} from one line of stdin")),
                    default: None,
                },
            });
            continue;
        }

        let (base_flag, param_type, description) = if field.name.is_empty() {
            if in_body {
                (
                    "--body".to_string(),
                    "json_body",
                    "Request body as a JSON object, @file, or - for stdin".to_string(),
                )
            } else {
                (
                    "--query".to_string(),
                    "query_string",
                    "Extra query string, e.g. 'a=1&b=2'".to_string(),
                )
            }
        } else {
            let label = segments.join(".");
            let is_file = shape.multipart
                && in_body
                && matches!(field.ty, FieldType::Unknown)
                && (leaf.starts_with("attachment")
                    || leaf.starts_with("file")
                    || shape.body.len() == 1);
            let ptype = match field.ty {
                _ if is_file => "file",
                FieldType::Array if !in_body => "string[]",
                _ if !in_body && leaf.ends_with("[]") => "string[]",
                FieldType::Unknown if in_body && !shape.multipart && !is_text_field_name(&leaf) => {
                    "json"
                }
                FieldType::Unknown | FieldType::String | FieldType::Md5 | FieldType::Object
                    if !in_body =>
                {
                    "string"
                }
                FieldType::Unknown | FieldType::String | FieldType::Md5 => "string",
                FieldType::Integer => "integer",
                FieldType::Number => "number",
                FieldType::Boolean => "boolean",
                FieldType::Array => "array",
                FieldType::Object => "object",
            };
            let what = match ptype {
                "file" => "file path to upload",
                "json" => "JSON value or plain text",
                "object" => "JSON object, @file, or - for stdin",
                "array" => "JSON array or comma-separated list",
                "string[]" => "comma-separated list",
                other => other,
            };
            let place = if in_body {
                "Body field"
            } else {
                "Query parameter"
            };
            // `data.exercise.id` reads as `--exercise-id`; a bare `--id` would look like the route's id.
            let flag_name = match segments.as_slice() {
                [.., parent, id] if in_body && id == "id" => format!("{parent}_id"),
                _ => leaf,
            };
            (
                to_kebab_flag(&flag_name),
                ptype,
                format!("{place} '{label}' ({what})"),
            )
        };

        let taken = |flag: &str, params: &[ParamSpec]| {
            params.iter().any(|p| p.cli_flag == flag)
                || (RESERVED_FLAGS.contains(&flag)
                    && !matches!(flag, "--limit" | "--offset" | "--cursor"))
                || flag == "--dry-run"
        };
        let mut flag = base_flag.clone();
        if taken(&flag, params) {
            flag = if segments.len() > 1 {
                to_kebab_flag(&segments.join("-"))
            } else {
                format!("--param-{}", base_flag.trim_start_matches('-'))
            };
        }
        let mut idx = 2usize;
        let stem = flag.clone();
        while taken(&flag, params) {
            flag = format!("{stem}-{idx}");
            idx += 1;
        }
        params.push(ParamSpec {
            name: field.name.clone(),
            cli_flag: flag,
            location,
            param_type: param_type.to_string(),
            required: field.required && field.constant.is_none(),
            description: Some(description),
            default: field.constant.clone(),
        });
    }
}

/// Replaces colliding command names with ones that include every static path segment, so
/// `/posts/{id}/like` and `/comments/{id}/like` become `posts-like` and `comments-like`.
fn qualify_colliding_command_paths(endpoints: &mut [EndpointSpec]) {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for ep in endpoints.iter() {
        *counts.entry(ep.command_path.clone()).or_default() += 1;
    }
    for ep in endpoints.iter_mut() {
        if counts.get(&ep.command_path).copied().unwrap_or(0) < 2 {
            continue;
        }
        let Some((_, verb)) = ep.command_path.rsplit_once(' ') else {
            continue;
        };
        let verb = verb.to_string();
        let segments: Vec<String> = ep
            .path_template
            .split('/')
            .filter(|s| !s.is_empty() && !s.starts_with('{') && *s != "api")
            .filter(|s| {
                !(s.starts_with('v') && s.len() > 1 && s[1..].chars().all(|c| c.is_ascii_digit()))
            })
            .map(|s| to_kebab_flag(s).trim_start_matches('-').to_string())
            .collect();
        let resource = segments.join("-");
        if resource.is_empty() || RESERVED_COMMAND_ROOTS.contains(&resource.as_str()) {
            continue;
        }
        ep.command_path = format!("{resource} {verb}");
    }
}

/// `credentialLogin` -> `Credential login`
fn humanize_operation(name: &str) -> String {
    let words = to_kebab_flag(name)
        .trim_start_matches('-')
        .replace('-', " ");
    let mut chars = words.chars();
    chars
        .next()
        .map(|c| c.to_ascii_uppercase().to_string() + chars.as_str())
        .unwrap_or_default()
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

    if report.endpoints.is_empty() && report.openapi_documents.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "no frontend API endpoints discovered from '{entry_url}' across {} bundle(s)",
                report.bundles_fetched.len()
            ),
        )
        .with_hint(
            "The site may be purely server-rendered HTML, load scripts dynamically, or challenge first-party JS; supply an authorized HAR 1.2 capture or OpenAPI spec instead",
        ));
    }

    let fetch_origin = url::Url::parse(entry_url)
        .ok()
        .map(|u| u.origin().ascii_serialization());
    if report.endpoints.is_empty() {
        let mut bundle = fuse_discovered_openapi(
            cli_name,
            fetch_origin.as_deref(),
            policy,
            None,
            &report.openapi_documents,
        )?;
        attach_documented_remote_unknowns(&mut bundle, &report.documented_remotes);
        return Ok(bundle);
    }

    let parsed_entry = url::Url::parse(entry_url).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid web URL '{entry_url}': {e}"),
        )
    })?;
    let entry_origin = parsed_entry.origin().ascii_serialization();
    let entry_host = parsed_entry
        .host_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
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

    let shapes: BTreeMap<(String, String), &RequestShape> = report
        .request_shapes
        .iter()
        .map(|s| ((s.method.clone(), structural_key(&s.path)), s))
        .collect();
    // `auth login` replaces the raw login endpoint.
    let login_path = match &report.auth_detected {
        AuthFlow::PasswordLogin { login_path, .. } => Some(login_path.as_str()),
        _ => None,
    };

    for cand in &report.endpoints {
        if cand.method == "POST" && login_path == Some(cand.path.as_str()) {
            continue;
        }
        let shape = shapes
            .get(&(cand.method.clone(), structural_key(&cand.path)))
            .copied();
        let method = cand.method.clone();
        let path_template = cand.path.clone();
        let command_path = sanitize_web_command_path(&method, &path_template);
        let has_id_param = path_template.contains('{');
        let protocol = match method.as_str() {
            "WS" => TransportProtocol::WebSocket,
            "SSE" => TransportProtocol::Sse,
            _ => TransportProtocol::Http11,
        };
        let is_stream = matches!(
            protocol,
            TransportProtocol::WebSocket | TransportProtocol::Sse
        );
        let effects = match method.as_str() {
            "GET" | "HEAD" | "OPTIONS" | "WS" | "SSE" => Effects::ReadOnly,
            "PUT" | "DELETE" => Effects::Idempotent,
            _ => Effects::NonIdempotent,
        };
        let destructive = method == "DELETE";
        let mut params = extract_web_path_params(&path_template);
        if cand.call_site == "html:ssr-detail" {
            for param in &mut params {
                if param.location == ParamLocation::Path {
                    param.cli_flag = param.name.clone();
                    param.description = Some(format!(
                        "Listing {} as an id, path, or absolute URL",
                        param.name
                    ));
                }
            }
        }
        if let Some(shape) = shape {
            append_shape_params(shape, &mut params);
        }
        let mut output_fields = Vec::new();
        let mut cardinality = Cardinality::Single;
        let mut pagination = None;
        let mut confidence = Confidence::Medium;
        let mut coverage = CoverageSummary::default();

        let ssr_page = report
            .ssr_pages
            .iter()
            .find(|p| p.path == path_template && method == "GET");
        if let Some(page) = ssr_page {
            let mut exchange = ssr_html_exchange(page);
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
            confidence = Confidence::Verified;
            coverage = CoverageSummary {
                observed_requests: 1,
                distinct_status_codes: vec![200],
                notes: vec![format!(
                    "Verified via public SSR HTML hydration ({})",
                    page.extraction.kind
                )],
            };
            scrubbed_exchanges.push(exchange);
        }

        // Optional safe read-only GET probing for parameter-free endpoints against the preferred base URL.
        if ssr_page.is_none()
            && opts.probe_get
            && !is_stream
            && method == "GET"
            && !has_id_param
            && !params.iter().any(|p| p.required || p.default.is_some())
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
                                default: None,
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
                "protocol": protocol,
            }),
        );
        rec.coverage = coverage;
        let ev_id = ledger.insert(rec);

        endpoints.push(EndpointSpec {
            command_path: command_path.clone(),
            description: match shape.and_then(|s| s.operation.as_deref()) {
                Some(op) => format!("{}: {method} {path_template}", humanize_operation(op)),
                None => format!("{} {}", describe_verb(&command_path), path_template),
            },
            method,
            path_template,
            effects,
            output_kind: if is_stream {
                OutputKind::Stream
            } else {
                OutputKind::Data
            },
            cardinality: if is_stream { None } else { Some(cardinality) },
            pagination: if is_stream { None } else { pagination },
            destructive,
            idempotency_header: None,
            static_headers: Vec::new(),
            params,
            output_fields,
            media_type: shape.and_then(|s| {
                if s.multipart {
                    Some("multipart/form-data".to_string())
                } else if s.sends_json {
                    Some("application/json".to_string())
                } else if !s.body.is_empty() {
                    Some("application/x-www-form-urlencoded".to_string())
                } else {
                    None
                }
            }),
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
                format!(
                    "GraphQL {} {} via {} -> {command_path}",
                    op.kind, op.name, gql_ep.path
                ),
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

    qualify_colliding_command_paths(&mut endpoints);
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

    let skipped = report.crawl_stats.bundles_skipped_budget;
    if skipped > 0 {
        unknowns.push(ResidualUnknown {
            id: "unk_web_crawl_budget".to_string(),
            kind: "crawl_budget_exhausted".to_string(),
            question: "The crawl budget ended before every discovered JS bundle was analyzed; endpoints may be missing.".to_string(),
            suggested_action: "Re-run synthesize with a higher --max-bundles or --max-crawl-secs.".to_string(),
            resolved: false,
        });
    }

    if report.challenged_bundles > 0 {
        unknowns.push(ResidualUnknown {
            id: "unk_web_bundle_bot_challenge".to_string(),
            kind: "bot_challenge_required".to_string(),
            question: format!(
                "{} first-party JS bundle(s) returned a bot challenge; bundle-derived API discovery may be incomplete.",
                report.challenged_bundles
            ),
            suggested_action: "Supply an authorized HAR 1.2 capture of the site's API traffic, or rely on public SSR HTML hydration when the document itself is reachable.".to_string(),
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

    let bundle = SynthesisBundle {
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
            auth_alternatives: report.auth_alternatives,
            endpoints,
            unknowns,
        },
        scrubbed_exchanges,
        ledger,
    };
    let mut bundle = fuse_discovered_openapi(
        cli_name,
        fetch_origin.as_deref(),
        policy,
        Some(bundle),
        &report.openapi_documents,
    )?;
    attach_documented_remote_unknowns(&mut bundle, &report.documented_remotes);
    Ok(bundle)
}

fn collect_documented_remotes(pages: &[(String, String)]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for (_, html) in pages {
        for remote in extract_ssh_remotes(html) {
            let line = match remote.command {
                Some(cmd) => format!("ssh {} {cmd}", remote.user_host),
                None => format!("ssh {}", remote.user_host),
            };
            out.insert(line);
        }
        for url in extract_git_clone_urls(html) {
            out.insert(format!("git clone {url}"));
        }
    }
    out.into_iter().collect()
}

fn attach_documented_remote_unknowns(bundle: &mut SynthesisBundle, remotes: &[String]) {
    if remotes.is_empty() {
        return;
    }
    if bundle
        .target
        .unknowns
        .iter()
        .any(|u| u.id == "unk_web_documented_remotes")
    {
        return;
    }
    bundle.target.unknowns.push(ResidualUnknown {
        id: "unk_web_documented_remotes".to_string(),
        kind: "documented_ssh_or_git_remote".to_string(),
        question: format!(
            "Public HTML documents non-HTTP remotes that are outside the generated HTTP CLI: {}.",
            remotes.join("; ")
        ),
        suggested_action: "Use the documented SSH/Git remote with the site's published client; HTTP maintainer actions remain available when the site exposes them as forms or OpenAPI operations.".to_string(),
        resolved: false,
    });
}

fn fuse_discovered_openapi(
    cli_name: &str,
    fetch_origin: Option<&str>,
    policy: PolicyMode,
    web_bundle: Option<SynthesisBundle>,
    docs: &[DiscoveredOpenApi],
) -> Result<SynthesisBundle, ToolError> {
    let mut merged = web_bundle;
    for doc in docs {
        let spec = synthesize_from_openapi_with_origin(
            cli_name,
            &doc.url,
            &doc.body,
            policy,
            fetch_origin,
        )?;
        merged = Some(match merged {
            Some(mut current) => {
                let fused = fuse_specs(&spec.target, &current.target);
                for rec in spec.ledger.iter() {
                    current.ledger.insert(rec.clone());
                }
                current.scrubbed_exchanges.extend(spec.scrubbed_exchanges);
                SynthesisBundle {
                    target: fused.merged,
                    scrubbed_exchanges: current.scrubbed_exchanges,
                    ledger: current.ledger,
                }
            }
            None => spec,
        });
    }
    merged.ok_or_else(|| {
        ToolError::new(
            ErrorKind::Usage,
            "no frontend API endpoints or OpenAPI documents discovered",
        )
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
                && matches!(parsed.scheme(), "http" | "https")
                && let Some(host) = parsed.host_str()
            {
                let lower = host.to_ascii_lowercase();
                if lower == exact_api
                    || (dedicated_api.is_none()
                        && host_matches_domain(&lower, dom)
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
    fn importmap_modules_are_bundles_and_client_challenge_pages_are_refused() {
        let html = r#"<script type="importmap" data-turbo-track="reload">{"imports":{"application":"https://assets.example.test/app-1.js","lib/api":"/assets/api-2.js"},"scopes":{"/x/":{"y":"/assets/y-3.js"}}}</script>"#;
        let urls = extract_script_urls("https://app.example.test/", html);
        for want in [
            "https://assets.example.test/app-1.js",
            "https://app.example.test/assets/api-2.js",
            "https://app.example.test/assets/y-3.js",
        ] {
            assert!(urls.iter().any(|u| u == want), "missing {want} in {urls:?}");
        }
        let page = "<!doctype html><html><head><title>Client Challenge</title></head></html>";
        let err = check_bot_challenge_with_ctype(
            "https://app.example.test/",
            200,
            Some("text/html"),
            page,
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::BotChallengeRequired);
    }

    #[test]
    fn extract_script_urls_honors_html_base_href() {
        let html = r#"<!doctype html>
<html>
<head>
  <base href="/client/en-US/">
  <script src="polyfills-3LBCLK2H.js" type="module"></script>
  <script src="main-252PFTB3.js" type="module"></script>
</head>
</html>"#;

        let urls = extract_script_urls("https://framatube.org/", html);
        assert_eq!(
            urls,
            vec![
                "https://framatube.org/client/en-US/main-252PFTB3.js".to_string(),
                "https://framatube.org/client/en-US/polyfills-3LBCLK2H.js".to_string(),
            ]
        );
    }

    #[test]
    fn extract_script_urls_recovers_inline_imports_islands_and_manifests() {
        let html = r#"<!doctype html>
<html>
<body>
  <script nonce="abc">Promise.all([import("/_app/immutable/entry/start.CPcjlHki.js"), import("/_app/immutable/entry/app.7T6hXl9X.js")])</script>
  <astro-island component-url="/assets/Hero-123.js" renderer-url="/assets/client.js"></astro-island>
  <script src="https://kit.fontawesome.com/abc.js"></script>
  <script src="https://public-assets.example.com/public/js-tracking/' + x"></script>
</body>
</html>"#;

        let urls = extract_script_urls("https://app.example.com/", html);
        assert_eq!(
            urls,
            vec![
                "https://app.example.com/_app/immutable/entry/app.7T6hXl9X.js".to_string(),
                "https://app.example.com/_app/immutable/entry/start.CPcjlHki.js".to_string(),
                "https://app.example.com/assets/Hero-123.js".to_string(),
                "https://app.example.com/assets/client.js".to_string(),
            ]
        );

        let manifest_only = r#"<html><body><script>window.__m={preloads:["/assets/index-MHM_LPsG.js"]};</script></body></html>"#;
        assert_eq!(
            extract_script_urls("https://railway.example.com/", manifest_only),
            vec!["https://railway.example.com/assets/index-MHM_LPsG.js".to_string()]
        );

        let mut signals = SpaAuthSignals::default();
        signals.scan_source(
            r#"<script src="https://accounts.google.com/gsi/client"></script>
               <a href="https://github.com/login/oauth/authorize?client_id=abc">GitHub</a>
               <a href="https://login.microsoftonline.com/common/oauth2/v2.0/authorize">MS</a>"#,
        );
        let (primary, alts) = signals.into_auth_flow_and_alternatives("DEMO");
        assert!(
            matches!(primary, AuthFlow::OAuth2Pkce { ref authorize_url, .. } if authorize_url.contains("accounts.google.com"))
        );
        assert_eq!(alts.len(), 2);
        assert!(
            matches!(&alts[0], AuthFlow::OAuth2Pkce { authorize_url, .. } if authorize_url.contains("github.com/login/oauth"))
        );
        assert!(
            matches!(&alts[1], AuthFlow::OAuth2Pkce { authorize_url, .. } if authorize_url.contains("login.microsoftonline.com"))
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
        assert!(
            paths.contains(&"/api/v1/crates/{crate_id}/versions"),
            "paths={paths:?}"
        );
        assert!(
            paths.contains(&"/api/v1/users/{id}/profile"),
            "paths={paths:?}"
        );
        assert!(paths.contains(&"/api/v1/summary"), "paths={paths:?}");
        assert!(paths.contains(&"/api/v1/health"), "paths={paths:?}");
        assert!(
            !paths
                .iter()
                .any(|p| p.contains("svg") || p.contains("logo.png"))
        );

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
        assert!(pairs.contains(&(
            "PATCH".to_string(),
            "/api/v2/exercises/{exercise_id}".to_string()
        )));
        assert!(pairs.contains(&(
            "DELETE".to_string(),
            "/api/v2/exercises/{exercise_id}".to_string()
        )));
        assert!(pairs.contains(&("GET".to_string(), "/api/v2/equipment-types".to_string())));
        assert!(pairs.contains(&("GET".to_string(), "/api/v2/profile".to_string())));
        assert!(pairs.contains(&("GET".to_string(), "/api/v2/logs".to_string())));

        // AST-resolved write-only paths must NOT be polluted by phantom fallback `GET`s.
        assert!(!pairs.contains(&("GET".to_string(), "/api/v2/exercises".to_string())));
        assert!(!pairs.contains(&(
            "GET".to_string(),
            "/api/v2/exercises/{exercise_id}".to_string()
        )));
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
        assert!(
            !paths
                .iter()
                .any(|p| p.contains("svg") || p.contains("MathML"))
        );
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
        assert!(
            bundle
                .target
                .extra_origins
                .contains(&"https://modrinth.test".to_string())
        );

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
        assert!(
            paths.contains(&"/v3/collection/{collection_id}"),
            "paths={paths:?}"
        );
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

        let report =
            inspect_web_frontend_with("https://hf.test/", &WebFrontendOptions::default(), &fetcher)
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
    fn extra_pages_password_login_and_request_shapes_reach_the_target_spec() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://gym.test/login",
            "text/html",
            r#"<html><head><script src="/a.js"></script></head></html>"#,
        );
        fetcher.insert_ok(
            "https://gym.test/logs",
            "text/html",
            r#"<html><head><script src="/a.js"></script><script src="/b.js"></script></head></html>"#,
        );
        fetcher.insert_ok(
            "https://gym.test/a.js",
            "application/javascript",
            r#"
                export async function login(u, p) {
                    return postEndpoint("/api/auth/login", {platform: "web", username: u, passwordMd5: md5(p)});
                }
                export const ban = (id) => postEndpoint(`/api/admin/users/${id}/ban`, {});
                export const icon = "/api/media/208f9367-0adc-4d0c-9a20-93d2038092af";
            "#,
        );
        fetcher.insert_ok(
            "https://gym.test/b.js",
            "application/javascript",
            r#"
                export const likePost = (t, e) => postEndpoint(`/api/posts/${t}/like`, {targetId: e});
                export const likeComment = (t, e) => postEndpoint(`/api/comments/${t}/like`, {targetId: e});
                export const addDay = (v) => postEndpoint(`/api/routines/${v?.id}/days`, {data: {name: "New Day"}});
            "#,
        );
        let options = WebFrontendOptions {
            extra_pages: vec!["/logs".to_string()],
            exclude_paths: vec!["/api/admin".to_string()],
            ..WebFrontendOptions::default()
        };
        let run = |opts: &WebFrontendOptions| {
            synthesize_from_web_url_with(
                "gym",
                "https://gym.test/login",
                opts,
                PolicyMode::CleanRoom,
                &fetcher,
            )
            .unwrap()
            .target
        };
        let target = run(&options);

        assert_eq!(
            target.auth,
            AuthFlow::PasswordLogin {
                login_path: "/api/auth/login".to_string(),
                username_field: "/username".to_string(),
                password_field: "/passwordMd5".to_string(),
                password_md5: true,
                static_fields: vec![("/platform".to_string(), serde_json::json!("web"))],
                bearer: false,
                form_urlencoded: false,
            }
        );
        let routes: BTreeMap<&str, (&str, &str)> = target
            .endpoints
            .iter()
            .map(|e| {
                (
                    e.command_path.as_str(),
                    (e.method.as_str(), e.path_template.as_str()),
                )
            })
            .collect();
        assert_eq!(
            routes,
            BTreeMap::from([
                (
                    "comments-like create",
                    ("POST", "/api/comments/{comment_id}/like")
                ),
                ("days create", ("POST", "/api/routines/{id}/days")),
                ("media get", ("GET", "/api/media/{media_id}")),
                ("posts-like create", ("POST", "/api/posts/{post_id}/like")),
            ]),
            "login is `auth login`, admin is excluded, a UUID is a parameter"
        );
        let day = &target
            .endpoints
            .iter()
            .find(|e| e.command_path == "days create")
            .unwrap();
        let name = day.params.iter().find(|p| p.name == "/data/name").unwrap();
        assert_eq!(
            (name.cli_flag.as_str(), name.param_type.as_str()),
            ("--name", "string")
        );
        assert_eq!(name.default, Some(serde_json::json!("New Day")));
        assert!(
            !target
                .unknowns
                .iter()
                .any(|u| u.id == "unk_web_crawl_budget")
        );

        let truncated = WebFrontendOptions {
            max_bundles: 1,
            ..options
        };
        assert!(
            run(&truncated)
                .unknowns
                .iter()
                .any(|u| u.id == "unk_web_crawl_budget")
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
        assert!(
            !paths.contains("/api/event"),
            "plausible /api/event must be filtered: {paths:?}"
        );
        assert!(
            paths.contains("/api/page_views/{page_view_id}"),
            "paths={paths:?}"
        );
        assert!(
            paths.contains("/api/v1/entities/{entity_id}/items/{item_id}"),
            "paths={paths:?}"
        );
    }

    #[test]
    fn large_single_line_minified_bundle_completes_under_one_second() {
        // Synthesize a ~1.5MB single-line minified JS bundle (analogous to angular.dev main-*.js)
        // packed with quotes, backticks, parentheses, and a few real API calls.
        let mut big = String::with_capacity(1_600_000);
        big.push_str(r#"const apiA=()=>fetch("/api/v1/guides");"#);
        let chunk = r#"function f(a,b){const s="lorem_ipsum_angular_component_template_attr";const t=`item_${a}_val`;return a+b;}"#;
        while big.len() < 1_500_000 {
            big.push_str(chunk);
        }
        big.push_str(r#"const apiB=(slug)=>fetch(`/api/v1/docs/${slug}`,{method:"POST"});"#);
        assert!(big.len() >= 1_500_000);
        assert!(!big.contains('\n'));

        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://angular.test/",
            "text/html",
            r#"<html><head><script type="module" src="/main-ABC123.js"></script></head></html>"#,
        );
        fetcher.insert_ok(
            "https://angular.test/main-ABC123.js",
            "application/javascript",
            &big,
        );

        let started = std::time::Instant::now();
        let report = inspect_web_frontend_with(
            "https://angular.test/",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap();
        let elapsed = started.elapsed();

        let max_elapsed = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(5)
        } else {
            std::time::Duration::from_secs(1)
        };
        assert!(
            elapsed < max_elapsed,
            "1.5MB single-line bundle took {elapsed:?} (expected <{max_elapsed:?})"
        );
        let pairs: BTreeSet<(&str, &str)> = report
            .endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.path.as_str()))
            .collect();
        assert!(
            pairs.contains(&("GET", "/api/v1/guides")),
            "pairs={pairs:?}"
        );
        assert!(
            pairs.contains(&("POST", "/api/v1/docs/{slug}")),
            "pairs={pairs:?}"
        );
    }

    #[test]
    fn websocket_and_eventsource_endpoints_synthesize_valid_stream_clispec() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://realtime.test/",
            "text/html",
            r#"<html><head><script src="/app.js"></script></head></html>"#,
        );
        fetcher.insert_ok(
            "https://realtime.test/app.js",
            "application/javascript",
            r#"
                export const connectTicker = () => new WebSocket("wss://ws.realtime.test/v1/ticker");
                export const connectEvents = (room) => new EventSource(`/api/v1/rooms/${room}/events`);
                export const listMarkets = () => fetch("/api/v1/markets");
            "#,
        );

        let bundle = synthesize_from_web_url_with(
            "realtime-cli",
            "https://realtime.test/",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();

        assert_eq!(bundle.target.base_url, "https://realtime.test");
        assert!(
            bundle
                .target
                .extra_origins
                .contains(&"wss://ws.realtime.test".to_string()),
            "extra_origins={:?}",
            bundle.target.extra_origins
        );

        let ws_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.method == "WS" && e.path_template == "/v1/ticker")
            .expect("WS endpoint missing");
        assert_eq!(ws_ep.output_kind, OutputKind::Stream);
        assert_eq!(ws_ep.cardinality, None);
        assert_eq!(ws_ep.effects, Effects::ReadOnly);

        let sse_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.method == "SSE" && e.path_template == "/api/v1/rooms/{room}/events")
            .expect("SSE endpoint missing");
        assert_eq!(sse_ep.output_kind, OutputKind::Stream);
        assert_eq!(sse_ep.cardinality, None);
        assert_eq!(sse_ep.effects, Effects::ReadOnly);

        let clispec = compile_target_to_clispec(&bundle.target);
        let report = validate_clispec(&clispec);
        assert!(
            report.valid && report.score == 100 && report.warning_count == 0,
            "clispec findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn htmx_attributes_and_html_forms_yield_deterministic_endpoints() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://hypermedia.test/",
            "text/html",
            r##"<!doctype html>
            <html><body>
                <button hx-get="/clicked">Click</button>
                <button hx-post="/items/create">Create</button>
                <button hx-put="/items/42">Put</button>
                <button hx-patch="/items/42/title">Patch</button>
                <button data-hx-delete="/items/42">Delete</button>
                <form method="get" action="/packages/search"><input name="q"></form>
                <form method="POST" action="sessions"><input name="email"></form>
                <form action="/"><input name="ignored_root"></form>
                <form action="#anchor"><input name="ignored_hash"></form>
            </body></html>"##,
        );

        let bundle = synthesize_from_web_url_with(
            "hypermedia-cli",
            "https://hypermedia.test/",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();

        let pairs: BTreeSet<(&str, &str)> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.path_template.as_str()))
            .collect();
        assert!(pairs.contains(&("GET", "/clicked")), "pairs={pairs:?}");
        assert!(
            pairs.contains(&("POST", "/items/create")),
            "pairs={pairs:?}"
        );
        assert!(pairs.contains(&("PUT", "/items/42")), "pairs={pairs:?}");
        assert!(
            pairs.contains(&("PATCH", "/items/42/title")),
            "pairs={pairs:?}"
        );
        assert!(pairs.contains(&("DELETE", "/items/42")), "pairs={pairs:?}");
        assert!(
            pairs.contains(&("GET", "/packages/search")),
            "pairs={pairs:?}"
        );
        assert!(pairs.contains(&("POST", "/sessions")), "pairs={pairs:?}");

        let clispec = compile_target_to_clispec(&bundle.target);
        let report = validate_clispec(&clispec);
        assert!(
            report.valid && report.score == 100 && report.warning_count == 0,
            "clispec findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn spa_frameworks_sveltekit_data_trpc_remix_ts_chunks_and_nuxt_fetch() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://frameworks.test/",
            "text/html",
            r#"<!doctype html><html><head>
                <link rel="modulepreload" href="/assets/entry.client-ABC.ts">
                <script type="module" src="/assets/app.js"></script>
            </head><body></body></html>"#,
        );
        fetcher.insert_ok(
            "https://frameworks.test/assets/entry.client-ABC.ts",
            "application/javascript",
            r#"
                import("./route-loader-XYZ.ts");
                export const load = () => $fetch("/api/v1/remix-data", { method: "POST" });
            "#,
        );
        fetcher.insert_ok(
            "https://frameworks.test/assets/route-loader-XYZ.ts",
            "application/javascript",
            r#"export const fetchRoute = () => ofetch("/api/v1/route-detail");"#,
        );
        fetcher.insert_ok(
            "https://frameworks.test/assets/app.js",
            "application/javascript",
            r#"
                const sk = "/docs/getting-started/__data.json";
                const trpcSingle = "/api/trpc/user.byId";
                const trpcBatch = "/api/trpc/post.list,tag.list";
            "#,
        );

        let report = inspect_web_frontend_with(
            "https://frameworks.test/",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap();

        assert!(
            report
                .bundles_fetched
                .contains(&"https://frameworks.test/assets/entry.client-ABC.ts".to_string()),
            "bundles={:?}",
            report.bundles_fetched
        );
        assert!(
            report
                .bundles_fetched
                .contains(&"https://frameworks.test/assets/route-loader-XYZ.ts".to_string()),
            "bundles={:?}",
            report.bundles_fetched
        );

        let pairs: BTreeSet<(&str, &str)> = report
            .endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.path.as_str()))
            .collect();
        assert!(
            pairs.contains(&("POST", "/api/v1/remix-data")),
            "pairs={pairs:?}"
        );
        assert!(
            pairs.contains(&("GET", "/api/v1/route-detail")),
            "pairs={pairs:?}"
        );
        assert!(
            pairs.contains(&("GET", "/docs/getting-started/__data.json")),
            "pairs={pairs:?}"
        );
        assert!(
            pairs.contains(&("GET", "/api/trpc/user.byId")),
            "pairs={pairs:?}"
        );
        assert!(
            pairs.contains(&("GET", "/api/trpc/post.list")),
            "pairs={pairs:?}"
        );
        assert!(
            pairs.contains(&("GET", "/api/trpc/tag.list")),
            "pairs={pairs:?}"
        );
    }

    #[test]
    fn auth_inference_excludes_logout_detects_get_session_and_prioritizes_oauth2() {
        // 1. /auth/logout must NOT be chosen as login_url (svelte.dev scenario).
        let mut logout_fetcher = MockWebFetcher::new();
        logout_fetcher.insert_ok(
            "https://svelte.dev/",
            "text/html",
            r#"<html><head><script src="/app.js"></script></head></html>"#,
        );
        logout_fetcher.insert_ok(
            "https://svelte.dev/app.js",
            "application/javascript",
            r#"
                export const logout = () => fetch("/auth/logout", { method: "POST" });
                export const docs = () => fetch("https://svelte.dev/api/v1/packages");
                export const noisyThirdParty = () => fetch("https://vuejs.org/api/v1/should-ignore");
                export const placeholder1 = () => fetch("/api/v1/records/RECORD_ID");
                export const placeholder2 = () => fetch("/api/myapp/items");
            "#,
        );
        let svelte_report = inspect_web_frontend_with(
            "https://svelte.dev/",
            &WebFrontendOptions::default(),
            &logout_fetcher,
        )
        .unwrap();
        assert_eq!(
            svelte_report.auth_detected,
            AuthFlow::BrowserSession {
                login_url: String::new(),
                cookie_names: vec!["session".to_string()],
                csrf_header: None,
            }
        );
        let paths: BTreeSet<&str> = svelte_report
            .endpoints
            .iter()
            .map(|e| e.path.as_str())
            .collect();
        // entry_host (`svelte.dev`) must be exempted from NOISY_URL_HOSTS!
        assert!(paths.contains("/api/v1/packages"), "paths={paths:?}");
        // Third-party noisy host (`vuejs.org`) and docs placeholders must still be filtered!
        assert!(!paths.contains("/api/v1/should-ignore"), "paths={paths:?}");
        assert!(
            !paths.iter().any(|p| p.contains("RECORD_ID")),
            "paths={paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p.contains("myapp")),
            "paths={paths:?}"
        );

        // 2. /api/auth/get-session must trigger BrowserSession (nextjs.org / nuxt.com scenario).
        let mut session_fetcher = MockWebFetcher::new();
        session_fetcher.insert_ok(
            "https://nextjs.org/",
            "text/html",
            r#"<html><head><script src="/app.js"></script></head></html>"#,
        );
        session_fetcher.insert_ok(
            "https://nextjs.org/app.js",
            "application/javascript",
            r#"export const getSess = () => fetch("https://nextjs.org/api/auth/get-session");"#,
        );
        let next_report = inspect_web_frontend_with(
            "https://nextjs.org/",
            &WebFrontendOptions::default(),
            &session_fetcher,
        )
        .unwrap();
        assert!(
            matches!(next_report.auth_detected, AuthFlow::BrowserSession { .. }),
            "expected BrowserSession for /api/auth/get-session, got {:?}",
            next_report.auth_detected
        );

        // 3. /oauth/authorize or /oauth/token must prioritize BearerToken over BrowserSession (anilist.co scenario).
        let mut oauth_fetcher = MockWebFetcher::new();
        oauth_fetcher.insert_ok(
            "https://anilist.test/",
            "text/html",
            r#"<html><head><script src="/app.js"></script></head></html>"#,
        );
        oauth_fetcher.insert_ok(
            "https://anilist.test/app.js",
            "application/javascript",
            r#"
                export const auth = () => fetch("/api/v2/oauth/authorize", { credentials: "include" });
                export const token = () => fetch("/api/v2/oauth/token", { method: "POST" });
                export const sess = () => fetch("/auth/session");
            "#,
        );
        let oauth_report = inspect_web_frontend_with(
            "https://anilist.test/",
            &WebFrontendOptions::default(),
            &oauth_fetcher,
        )
        .unwrap();
        assert!(
            matches!(oauth_report.auth_detected, AuthFlow::BearerToken { .. }),
            "expected BearerToken when /oauth/authorize is present, got {:?}",
            oauth_report.auth_detected
        );
    }

    #[test]
    fn web_spa_rxjs_websocket_c4_param_normalization_and_mutating_leaf_post_inference() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://spa-polish.test/",
            "text/html",
            r#"<html><head><script src="/main.js"></script></head></html>"#,
        );
        fetcher.insert_ok(
            "https://spa-polish.test/main.js",
            "application/javascript",
            r#"
                import { webSocket } from "rxjs/webSocket";
                export const connectBlocks = () => webSocket({ url: "wss://spa-polish.test/api/v1/ws" });
                export const getCollection = (C4) => fetch(`/v3/collection/${C4}`);
                const ROUTES = [
                    "/api/v1/auth/logout",
                    "/api/v1/auth/sign-out",
                    "/api/v1/newsletter/subscribe",
                    "/api/v1/email/confirm",
                    "/api/v1/events/ingest",
                    "/api/v1/user/feedback",
                    "/api/v1/session/extend",
                    "/api/v1/status",
                ];
            "#,
        );

        let bundle = synthesize_from_web_url_with(
            "spa-polish",
            "https://spa-polish.test/",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();

        // 1. RxJS webSocket({ url }) -> WS / Stream (TransportProtocol::WebSocket)
        let ws_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/api/v1/ws")
            .expect("expected RxJS WebSocket endpoint /api/v1/ws");
        assert_eq!(ws_ep.method, "WS");
        assert_eq!(ws_ep.output_kind, OutputKind::Stream);

        // 2. 2-char minified param `{C4}` normalized to `{collection_id}`
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.path_template == "/v3/collection/{collection_id}"),
            "expected /v3/collection/{{collection_id}}, got {:?}",
            bundle
                .target
                .endpoints
                .iter()
                .map(|e| &e.path_template)
                .collect::<Vec<_>>()
        );
        assert!(
            !bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.path_template.contains("{C4}"))
        );

        // 3. Mutating leaf paths default to POST; read-only leaf paths remain GET.
        for post_path in [
            "/api/v1/auth/logout",
            "/api/v1/auth/sign-out",
            "/api/v1/newsletter/subscribe",
            "/api/v1/email/confirm",
            "/api/v1/events/ingest",
            "/api/v1/user/feedback",
            "/api/v1/session/extend",
        ] {
            let ep = bundle
                .target
                .endpoints
                .iter()
                .find(|e| e.path_template == post_path)
                .unwrap_or_else(|| panic!("missing expected endpoint {post_path}"));
            assert_eq!(
                ep.method, "POST",
                "expected POST for mutating leaf path {post_path}"
            );
        }
        let status_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/api/v1/status")
            .expect("missing /api/v1/status");
        assert_eq!(status_ep.method, "GET");
    }

    struct RecordingMockWebFetcher {
        inner: MockWebFetcher,
        fetched_urls: std::cell::RefCell<Vec<String>>,
        delay_ms: u64,
    }

    impl RecordingMockWebFetcher {
        fn new(inner: MockWebFetcher) -> Self {
            Self {
                inner,
                fetched_urls: std::cell::RefCell::new(Vec::new()),
                delay_ms: 0,
            }
        }

        fn with_delay_ms(mut self, delay_ms: u64) -> Self {
            self.delay_ms = delay_ms;
            self
        }

        fn fetched_urls(&self) -> Vec<String> {
            self.fetched_urls.borrow().clone()
        }
    }

    impl WebFetcher for RecordingMockWebFetcher {
        fn fetch(
            &self,
            url: &str,
            accept: Option<&str>,
            max_bytes: usize,
            timeout_secs: u64,
        ) -> Result<WebResponse, ToolError> {
            self.fetched_urls.borrow_mut().push(url.to_string());
            if self.delay_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(self.delay_ms));
            }
            self.inner.fetch(url, accept, max_bytes, timeout_secs)
        }
    }

    #[test]
    fn speculative_crawl_canonicalizes_and_deduplicates_urls_before_fetching() {
        let mut inner = MockWebFetcher::new();
        inner.insert_ok(
            "https://dedup.test/",
            "text/html",
            r#"<!doctype html><html><head>
                <link rel="modulepreload" href="/assets/app.js">
                <script type="module" src="/assets/app.js#top"></script>
                <script type="module" src="/assets/app.js/"></script>
                <script type="module" src="/assets/app.js?"></script>
                <script type="module" src="/assets/query.js?b=2&a=1"></script>
                <script type="module" src="/assets/query.js?a=1&b=2#frag"></script>
            </head><body></body></html>"#,
        );
        inner.insert_ok(
            "https://dedup.test/assets/app.js",
            "application/javascript",
            r#"
                const dupHop0 = () => import("./app.js#again");
                const hop1A = () => import("./chunk.js?z=9&k=1");
                const hop1B = () => import("./chunk.js?k=1&z=9#dup");
                export const listUsers = () => fetch("/api/v1/users");
            "#,
        );
        inner.insert_ok(
            "https://dedup.test/assets/query.js?a=1&b=2",
            "application/javascript",
            r#"export const noop = () => console.log("ui-only");"#,
        );
        inner.insert_ok(
            "https://dedup.test/assets/chunk.js?k=1&z=9",
            "application/javascript",
            r#"export const listOrders = () => fetch("/api/v1/orders");"#,
        );

        let fetcher = RecordingMockWebFetcher::new(inner);
        let report = inspect_web_frontend_with(
            "https://dedup.test/",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap();

        // Entry HTML + 3 unique canonical bundles (app.js, query.js?a=1&b=2, chunk.js?k=1&z=9).
        let all_fetches = fetcher.fetched_urls();
        let unique_fetches: BTreeSet<&str> = all_fetches.iter().map(String::as_str).collect();
        assert_eq!(
            all_fetches.len(),
            unique_fetches.len(),
            "fetcher must never receive duplicate URLs: {all_fetches:?}"
        );
        assert_eq!(report.crawl_stats.bundles_discovered, 3);
        assert_eq!(report.crawl_stats.bundles_fetched, 3);
        // 3 duplicate app.js refs in HTML + 1 duplicate query.js ref in HTML
        // + 1 hop-1 ref back to app.js + 1 duplicate hop-1 ref to chunk.js = 6 deduped refs.
        assert_eq!(report.crawl_stats.bundles_deduped, 6);
        assert_eq!(report.crawl_stats.bundles_skipped_budget, 0);
        // app.js and chunk.js yielded endpoints; query.js was UI-only -> 2 / 3 useful.
        assert_eq!(report.crawl_stats.useful_bundles, 2);
        let prec = report
            .crawl_stats
            .precision()
            .expect("precision must be Some");
        assert!(
            (prec - (2.0 / 3.0)).abs() < 1e-9,
            "unexpected precision: {prec}"
        );
    }

    #[test]
    fn speculative_crawl_byte_and_duration_budgets_cap_fetches_and_count_skips() {
        let mut inner = MockWebFetcher::new();
        inner.insert_ok(
            "https://budget.test/",
            "text/html",
            r#"<!doctype html><html><head>
                <script src="/assets/a.js"></script>
                <script src="/assets/b.js"></script>
                <script src="/assets/c.js"></script>
                <script src="/assets/d.js"></script>
            </head><body></body></html>"#,
        );
        let body_a = format!(
            "export const a = () => fetch('/api/v1/a'); // {}",
            "x".repeat(60)
        );
        let body_b = format!(
            "export const b = () => fetch('/api/v1/b'); // {}",
            "y".repeat(60)
        );
        let body_c = format!(
            "export const c = () => fetch('/api/v1/c'); // {}",
            "z".repeat(60)
        );
        let body_d = format!(
            "export const d = () => fetch('/api/v1/d'); // {}",
            "w".repeat(60)
        );
        let expected_two_bytes = body_a.len() + body_b.len();
        inner.insert_ok(
            "https://budget.test/assets/a.js",
            "application/javascript",
            &body_a,
        );
        inner.insert_ok(
            "https://budget.test/assets/b.js",
            "application/javascript",
            &body_b,
        );
        inner.insert_ok(
            "https://budget.test/assets/c.js",
            "application/javascript",
            &body_c,
        );
        inner.insert_ok(
            "https://budget.test/assets/d.js",
            "application/javascript",
            &body_d,
        );

        // Byte budget allows fetching a.js and b.js (crossing 150 bytes), then skips c.js and d.js.
        let byte_opts = WebFrontendOptions {
            max_total_bundle_bytes: 150,
            ..WebFrontendOptions::default()
        };
        let fetcher = RecordingMockWebFetcher::new(inner);
        let report =
            inspect_web_frontend_with("https://budget.test/", &byte_opts, &fetcher).unwrap();

        assert_eq!(report.crawl_stats.bundles_discovered, 4);
        assert_eq!(report.crawl_stats.bundles_fetched, 2);
        assert_eq!(report.crawl_stats.bundles_skipped_budget, 2);
        assert_eq!(report.crawl_stats.total_bundle_bytes, expected_two_bytes);
        assert_eq!(report.bundles_fetched.len(), 2);
        let fetched = fetcher.fetched_urls();
        assert!(
            !fetched
                .iter()
                .any(|u| u.ends_with("/c.js") || u.ends_with("/d.js"))
        );

        // Duration budget of 0 ms must immediately skip all 4 speculative bundles.
        let mut inner_time = MockWebFetcher::new();
        inner_time.insert_ok(
            "https://budget.test/",
            "text/html",
            r#"<!doctype html><html><head>
                <script src="/assets/a.js"></script>
                <script src="/assets/b.js"></script>
            </head><body></body></html>"#,
        );
        inner_time.insert_ok(
            "https://budget.test/assets/a.js",
            "application/javascript",
            &body_a,
        );
        inner_time.insert_ok(
            "https://budget.test/assets/b.js",
            "application/javascript",
            &body_b,
        );
        let time_opts = WebFrontendOptions {
            max_crawl_duration_ms: 0,
            ..WebFrontendOptions::default()
        };
        let time_fetcher = RecordingMockWebFetcher::new(inner_time);
        let time_report =
            inspect_web_frontend_with("https://budget.test/", &time_opts, &time_fetcher).unwrap();
        assert_eq!(time_report.crawl_stats.bundles_fetched, 0);
        assert_eq!(time_report.crawl_stats.bundles_skipped_budget, 2);
        assert_eq!(time_fetcher.fetched_urls(), vec!["https://budget.test/"]);
    }

    #[test]
    fn crawl_stats_precision_handles_zero_fetched_bundles_without_nan() {
        let empty = WebFrontendCrawlStats::default();
        assert_eq!(empty.precision(), None);
        assert_eq!(empty.precision_or_zero(), 0.0);
        assert!(!empty.precision_or_zero().is_nan());

        // Also verify end-to-end via inspect_web_frontend_with on a script-free page.
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://static.test/",
            "text/html",
            r#"<!doctype html><html><body><form method="POST" action="/api/v1/contact"></form></body></html>"#,
        );
        let report = inspect_web_frontend_with(
            "https://static.test/",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap();
        assert_eq!(report.crawl_stats.bundles_fetched, 0);
        assert_eq!(report.crawl_stats.useful_bundles, 0);
        assert_eq!(report.crawl_stats.precision(), None);
        assert_eq!(report.crawl_stats.precision_or_zero(), 0.0);
        assert!(!report.crawl_stats.precision_or_zero().is_nan());
    }

    #[test]
    fn crawl_elapsed_ms_never_leaks_into_synthesized_target_spec_or_clispec() {
        let build_fetcher = || {
            let mut inner = MockWebFetcher::new();
            inner.insert_ok(
                "https://determ.test/",
                "text/html",
                r#"<!doctype html><html><head>
                    <script type="module" src="/assets/app.js"></script>
                </head><body></body></html>"#,
            );
            inner.insert_ok(
                "https://determ.test/assets/app.js",
                "application/javascript",
                r#"export const getHealth = () => fetch("/api/v1/health");"#,
            );
            inner
        };

        let fast_fetcher = RecordingMockWebFetcher::new(build_fetcher());
        let slow_fetcher = RecordingMockWebFetcher::new(build_fetcher()).with_delay_ms(5);

        let report_fast = inspect_web_frontend_with(
            "https://determ.test/",
            &WebFrontendOptions::default(),
            &fast_fetcher,
        )
        .unwrap();
        let report_slow = inspect_web_frontend_with(
            "https://determ.test/",
            &WebFrontendOptions::default(),
            &slow_fetcher,
        )
        .unwrap();
        assert!(report_slow.crawl_stats.crawl_elapsed_ms >= 5);
        // Structural equality of reports remains deterministic across different timings.
        assert_eq!(report_fast, report_slow);

        let bundle_fast = synthesize_from_web_url_with(
            "determ-cli",
            "https://determ.test/",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &fast_fetcher,
        )
        .unwrap();
        let bundle_slow = synthesize_from_web_url_with(
            "determ-cli",
            "https://determ.test/",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &slow_fetcher,
        )
        .unwrap();

        let target_fast_json = serde_json::to_string_pretty(&bundle_fast.target).unwrap();
        let target_slow_json = serde_json::to_string_pretty(&bundle_slow.target).unwrap();
        assert_eq!(target_fast_json, target_slow_json);
        assert!(!target_fast_json.contains("crawl_elapsed_ms"));

        let clispec_fast = compile_target_to_clispec(&bundle_fast.target);
        let clispec_slow = compile_target_to_clispec(&bundle_slow.target);
        let clispec_fast_json = serde_json::to_string_pretty(&clispec_fast).unwrap();
        let clispec_slow_json = serde_json::to_string_pretty(&clispec_slow).unwrap();
        assert_eq!(clispec_fast_json, clispec_slow_json);
        assert!(!clispec_fast_json.contains("crawl_elapsed_ms"));
    }

    #[test]
    fn html_link_discovery_and_wp_json_routes_are_deterministic() {
        let html = r#"<!doctype html>
<html><head>
  <link rel="https://api.w.org/" href="https://blog.example.com/wp-json/" />
  <link rel="alternate" type="application/json" href="https://blog.example.com/wp-json/wp/v2/pages/42" />
  <link rel="EditURI" type="application/rsd+xml" href="/w/api.php?action=rsd" />
  <link rel="search" type="application/opensearchdescription+xml" href="/opensearch.xml" />
  <link rel="alternate" type="application/rss+xml"
        href="/feed.rss" title="RSS" />
  <link rel="alternate" type="application/json" href="https://thirdparty.cdn.example/ignored.json" />
</head><body></body></html>"#;

        let disc = extract_html_link_discovery("https://blog.example.com/", html);
        assert_eq!(
            disc.wp_json_roots,
            vec!["https://blog.example.com/wp-json/"]
        );
        let paths: Vec<String> = disc.endpoints.iter().map(|e| e.path.clone()).collect();
        assert!(paths.contains(&"/wp-json/".to_string()));
        assert!(paths.contains(&"/wp-json/wp/v2/pages/42".to_string()));
        assert!(paths.contains(&"/w/api.php".to_string()));
        assert!(paths.contains(&"/opensearch.xml".to_string()));
        assert!(paths.contains(&"/feed.rss".to_string()));
        assert!(!paths.iter().any(|p| p.contains("ignored.json")));

        let wp_v2_json = r#"{
            "namespace": "wp/v2",
            "authentication": {"application-passwords": {"endpoints": {"authorization": "https://blog.example.com/wp-admin/authorize-application.php"}}},
            "routes": {
                "/wp/v2/posts": {"methods": ["GET", "POST"]},
                "/wp/v2/posts/(?P<id>[\\d]+)": {"methods": ["GET", "DELETE"]}
            }
        }"#;
        let (routes, has_app_pw) =
            parse_wp_json_routes("https://blog.example.com/wp-json/", wp_v2_json);
        assert!(has_app_pw);
        let pairs: Vec<(&str, &str)> = routes
            .iter()
            .map(|r| (r.method.as_str(), r.path.as_str()))
            .collect();
        assert!(pairs.contains(&("GET", "/wp-json/wp/v2/posts")));
        assert!(pairs.contains(&("POST", "/wp-json/wp/v2/posts")));
        assert!(pairs.contains(&("GET", "/wp-json/wp/v2/posts/{id}")));
        assert!(pairs.contains(&("DELETE", "/wp-json/wp/v2/posts/{id}")));
    }

    #[test]
    fn effective_redirect_url_resolves_relative_scripts_and_origin() {
        assert_eq!(
            WebFrontendCrawlConfig::default().max_bundle_bytes,
            12 * 1024 * 1024
        );

        struct RedirectFetcher;
        impl WebFetcher for RedirectFetcher {
            fn fetch(
                &self,
                url: &str,
                _accept: Option<&str>,
                _max_bytes: usize,
                _timeout_secs: u64,
            ) -> Result<WebResponse, ToolError> {
                if url == "https://apex.example" {
                    Ok(WebResponse {
                        url: "https://www.apex.example/en/".to_string(),
                        status: 200,
                        content_type: Some("text/html".to_string()),
                        body: r#"<!doctype html><html><head><script src="assets/app.js"></script></head></html>"#.to_string(),
                    })
                } else if url == "https://www.apex.example/en/assets/app.js" {
                    Ok(WebResponse {
                        url: url.to_string(),
                        status: 200,
                        content_type: Some("application/javascript".to_string()),
                        body:
                            r#"export async function load() { return fetch("/api/v1/catalog"); }"#
                                .to_string(),
                    })
                } else {
                    Err(ToolError::new(
                        ErrorKind::Network,
                        format!("unexpected url {url}"),
                    ))
                }
            }
        }

        let report = inspect_web_frontend_with(
            "https://apex.example",
            &WebFrontendOptions::default(),
            &RedirectFetcher,
        )
        .unwrap();
        assert_eq!(
            report.bundles_fetched,
            vec!["https://www.apex.example/en/assets/app.js".to_string()]
        );
        assert!(report.endpoints.iter().any(|e| e.path == "/api/v1/catalog"));
    }

    #[test]
    fn bot_challenge_utf8_boundary_wp_route_utf8_and_extra_pages_budget() {
        // 1. Multi-byte UTF-8 straddling byte 8192 must not fall back to scanning the whole body.
        let mut body = "a".repeat(8190);
        body.push('🚀'); // bytes 8190..8194 straddle 8192
        body.push_str("<div>cf-turnstile</div>");
        assert!(
            check_bot_challenge_with_ctype("https://example.com/", 200, Some("text/html"), &body)
                .is_ok()
        );

        // 2. Non-ASCII UTF-8 characters in WP REST routes are preserved intact.
        assert_eq!(
            wp_route_to_template("/wp/v2/café/(?P<id>[\\d]+)"),
            Some("/wp/v2/café/{id}".to_string())
        );

        // 3. extra_pages respects max_crawl_duration_ms budget.
        struct RejectExtraFetcher;
        impl WebFetcher for RejectExtraFetcher {
            fn fetch(
                &self,
                url: &str,
                _accept: Option<&str>,
                _max_bytes: usize,
                _timeout_secs: u64,
            ) -> Result<WebResponse, ToolError> {
                if url == "https://budget.example/" {
                    Ok(WebResponse {
                        url: url.to_string(),
                        status: 200,
                        content_type: Some("text/html".to_string()),
                        body: "<html><body>ok</body></html>".to_string(),
                    })
                } else {
                    Err(ToolError::new(
                        ErrorKind::Network,
                        format!("extra page should have been skipped by budget: {url}"),
                    ))
                }
            }
        }
        let opts = WebFrontendOptions {
            extra_pages: vec!["/second".to_string()],
            max_crawl_duration_ms: 0,
            ..WebFrontendOptions::default()
        };
        assert!(
            inspect_web_frontend_with("https://budget.example/", &opts, &RejectExtraFetcher)
                .is_ok()
        );
    }

    #[test]
    fn edgeprop_ssr_html_survives_challenged_first_party_bundles() {
        let html = include_str!("../../../fixtures/sg-rentals/edgeprop-condo.html");
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://www.edgeprop.sg/condo-apartment-for-rent?keyword=sea%20view&bedroom_min=3&asking_price_max=5500",
            "text/html",
            html,
        );
        fetcher.insert_status(
            "https://www.edgeprop.sg/listing/_next/static/chunks/main.js",
            403,
            "text/html",
            "<html><title>Just a moment...</title></html>",
        );
        let report = inspect_web_frontend_with(
            "https://www.edgeprop.sg/condo-apartment-for-rent?keyword=sea%20view&bedroom_min=3&asking_price_max=5500",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap();
        assert!(
            report
                .endpoints
                .iter()
                .any(|e| e.method == "GET" && e.path == "/condo-apartment-for-rent"),
            "endpoints={:?}",
            report.endpoints
        );
        let shape = report
            .request_shapes
            .iter()
            .find(|s| s.path == "/condo-apartment-for-rent")
            .unwrap();
        let keys: Vec<&str> = shape.query.iter().map(|f| f.name.as_str()).collect();
        assert!(keys.contains(&"keyword"), "keys={keys:?}");
        assert!(keys.contains(&"bedroom_min"), "keys={keys:?}");
        assert!(keys.contains(&"asking_price_max"), "keys={keys:?}");
        assert!(report.challenged_bundles >= 1);
        assert_eq!(report.ssr_pages.len(), 1);

        let bundle = synthesize_from_web_url_with(
            "edgeprop",
            "https://www.edgeprop.sg/condo-apartment-for-rent?keyword=sea%20view&bedroom_min=3&asking_price_max=5500",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();
        let ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/condo-apartment-for-rent")
            .unwrap();
        assert!(ep.params.iter().any(|p| p.cli_flag == "--keyword"));
        assert!(ep.output_fields.iter().any(|f| f.name == "title"));
        assert!(
            ep.output_fields
                .iter()
                .any(|f| f.name == "images" || f.name == "url")
        );
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.command_path.ends_with(" get") && e.path_template.contains('{')),
            "expected listing detail get command, endpoints={:?}",
            bundle
                .target
                .endpoints
                .iter()
                .map(|e| (&e.command_path, &e.path_template))
                .collect::<Vec<_>>()
        );
        assert!(
            bundle
                .target
                .unknowns
                .iter()
                .any(|u| u.id == "unk_web_bundle_bot_challenge")
        );
        let clispec = compile_target_to_clispec(&bundle.target);
        let score = validate_clispec(&clispec);
        assert!(
            score.valid && score.score == 100,
            "findings={:?}",
            score.findings
        );
    }

    #[test]
    fn era_json_ld_listing_page_is_discovered_from_public_html() {
        let html = include_str!("../../../fixtures/sg-rentals/era-rent.html");
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://www.era.com.sg/property-for-rent",
            "text/html",
            html,
        );
        let bundle = synthesize_from_web_url_with(
            "era",
            "https://www.era.com.sg/property-for-rent",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();
        let ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/property-for-rent")
            .unwrap();
        assert!(
            ep.output_fields
                .iter()
                .any(|f| f.name == "url" || f.name == "name")
        );
        assert!(ep.params.iter().any(|p| p.cli_flag == "--listing-type"
            || p.cli_flag == "--keyword"
            || p.cli_flag == "--min-price"));
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.command_path == "listing get"),
            "endpoints={:?}",
            bundle
                .target
                .endpoints
                .iter()
                .map(|e| e.command_path.as_str())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn json_api_search_listings_synthesize_from_public_json_url() {
        let body = include_str!("../../../fixtures/sg-rentals/99co-search-listings.json");
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://www.99.co/api/v10/web/search/listings?listing_type=rent",
            "application/json",
            body,
        );
        let bundle = synthesize_from_web_url_with(
            "ninetynine",
            "https://www.99.co/api/v10/web/search/listings?listing_type=rent",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();
        let ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/api/v10/web/search/listings")
            .unwrap();
        assert!(ep.params.iter().any(|p| p.cli_flag == "--listing-type"));
        assert!(
            ep.output_fields
                .iter()
                .any(|f| f.name == "price" || f.name == "images")
        );
        assert!(
            bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.path_template.contains("/singapore/rent/property/")),
            "endpoints={:?}",
            bundle
                .target
                .endpoints
                .iter()
                .map(|e| e.path_template.as_str())
                .collect::<Vec<_>>()
        );
        let clispec = compile_target_to_clispec(&bundle.target);
        let score = validate_clispec(&clispec);
        assert!(
            score.valid && score.score == 100,
            "findings={:?}",
            score.findings
        );
    }

    #[test]
    fn ninetynine_filters_image_cdn_opaque_document_paths() {
        let html = include_str!("../../../fixtures/sg-rentals/99co-home.html");
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok("https://www.99.co/", "text/html", html);
        fetcher.insert_ok(
            "https://www.99.co/_next/static/chunks/app.js",
            "application/javascript",
            r#"fetch("/api/v1/web/search"); fetch("https://pic3.99.co/v3/AbCdEfGhIjKlMnOpQrStu1");"#,
        );
        let report = inspect_web_frontend_with(
            "https://www.99.co/",
            &WebFrontendOptions::default(),
            &fetcher,
        )
        .unwrap();
        let paths: Vec<&str> = report.endpoints.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"/api/v1/web/search"), "paths={paths:?}");
        assert!(
            !paths.iter().any(|p| p.starts_with("/v3/")),
            "opaque CMS/image paths leaked: {paths:?}"
        );
        assert!(
            !report.api_origins.iter().any(|o| o.contains("pic3.99.co")),
            "origins={:?}",
            report.api_origins
        );
    }

    #[test]
    fn live_html_forms_openapi_and_login_are_discovered_without_site_special_cases() {
        let mut fetcher = MockWebFetcher::new();
        fetcher.insert_ok(
            "https://session.test/",
            "text/html",
            include_str!("../../../fixtures/html-session/home.html"),
        );
        fetcher.insert_ok(
            "https://session.test/login",
            "text/html",
            include_str!("../../../fixtures/html-session/login.html"),
        );
        fetcher.insert_ok(
            "https://session.test/openapi.json",
            "application/json",
            include_str!("../../../fixtures/html-session/openapi.json"),
        );
        fetcher.insert_ok(
            "https://session.test/rpc/swagger",
            "text/html",
            include_str!("../../../fixtures/html-session/swagger.html"),
        );
        fetcher.insert_ok(
            "https://session.test/rpc/openapi.json",
            "application/json",
            include_str!("../../../fixtures/html-session/rpc-openapi.json"),
        );
        let bundle = synthesize_from_web_url_with(
            "session-cli",
            "https://session.test/",
            &WebFrontendOptions::default(),
            PolicyMode::CleanRoom,
            &fetcher,
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "https://session.test");
        assert!(
            matches!(
                bundle.target.auth,
                AuthFlow::PasswordLogin {
                    ref login_path,
                    form_urlencoded: true,
                    ..
                } if login_path == "/login"
            ),
            "auth={:?}",
            bundle.target.auth
        );
        let pairs: BTreeSet<(&str, &str)> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.path_template.as_str()))
            .collect();
        assert!(pairs.contains(&("GET", "/packages")), "pairs={pairs:?}");
        assert!(pairs.contains(&("GET", "/rpc")), "pairs={pairs:?}");
        assert!(
            pairs.contains(&("POST", "/pkgbase/{name}/adopt")),
            "pairs={pairs:?}"
        );
        assert!(
            pairs.contains(&("GET", "/rpc/v5/search/{arg}")),
            "pairs={pairs:?}"
        );
        let rpc = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.method == "GET" && e.path_template == "/rpc")
            .unwrap();
        assert!(
            rpc.params
                .iter()
                .any(|p| p.name == "arg[]" && p.param_type == "string[]"),
            "params={:?}",
            rpc.params
        );
        let packages = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.method == "GET" && e.path_template == "/packages")
            .unwrap();
        assert!(
            packages.params.iter().any(|p| p.name == "K"),
            "params={:?}",
            packages.params
        );
        for ep in &bundle.target.endpoints {
            for ev_id in &ep.evidence_ids {
                assert!(
                    bundle.ledger.get(ev_id).is_some(),
                    "endpoint '{}' references missing evidence id '{}'",
                    ep.command_path,
                    ev_id
                );
            }
        }
        assert!(
            bundle
                .target
                .unknowns
                .iter()
                .any(|u| u.id == "unk_web_documented_remotes"),
            "unknowns={:?}",
            bundle.target.unknowns
        );
    }
}
