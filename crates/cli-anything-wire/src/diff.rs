use cli_anything_ir::{OrderedHeader, WireBody, WireExchange};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

static UUID_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}").ok()
});

static TIMESTAMP_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})").ok()
});

struct CompiledNormalizer<'a> {
    cfg: &'a NormalizerConfig,
    custom: Vec<(Regex, String)>,
}

impl<'a> CompiledNormalizer<'a> {
    fn new(cfg: &'a NormalizerConfig) -> Self {
        let mut custom = Vec::with_capacity(cfg.custom_regexes.len());
        for (name, pattern) in &cfg.custom_regexes {
            if let Ok(re) = Regex::new(pattern) {
                custom.push((re, format!("<{name}>")));
            }
        }
        Self { cfg, custom }
    }
}

/// Built-in and custom normalizers applied during wire diffing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizerConfig {
    pub timestamps: bool,
    pub uuids: bool,
    pub volatile_headers: bool,
    pub json_key_order: bool,
    pub strict_header_order: bool,
    pub strict_header_casing: bool,
    #[serde(default)]
    pub custom_regexes: Vec<(String, String)>,
}

impl Default for NormalizerConfig {
    fn default() -> Self {
        Self {
            timestamps: true,
            uuids: true,
            volatile_headers: true,
            json_key_order: false,
            strict_header_order: true,
            strict_header_casing: false,
            custom_regexes: Vec::new(),
        }
    }
}

const VOLATILE_HEADERS: &[&str] = &[
    "date",
    "x-request-id",
    "x-trace-id",
    "cf-ray",
    "x-amzn-trace-id",
    "age",
    "via",
    "server-timing",
    "content-length",
    "host",
    "connection",
];

/// Classified wire diff mismatch kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireDiffCategory {
    ExchangeCountMismatch,
    MethodMismatch,
    UrlOrQueryMismatch,
    ProtocolMismatch,
    MissingHeader,
    ExtraHeader,
    HeaderValueMismatch,
    HeaderOrderMismatch,
    HeaderCasingMismatch,
    StatusMismatch,
    ContentEncodingMismatch,
    BodyMismatch,
    JsonFormattingOnly,
}

/// Single wire-level mismatch finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireDiffFinding {
    pub exchange_index: usize,
    pub category: WireDiffCategory,
    pub location: String,
    pub expected: String,
    pub actual: String,
}

/// Complete differential verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireDiffReport {
    pub matched: bool,
    pub exchanges_compared: usize,
    pub findings: Vec<WireDiffFinding>,
}

/// Compares expected vs actual wire exchanges with configurable normalization and strictness.
pub fn diff_exchanges(
    expected: &[WireExchange],
    actual: &[WireExchange],
    cfg: &NormalizerConfig,
) -> WireDiffReport {
    let norm = CompiledNormalizer::new(cfg);
    let mut findings = Vec::new();
    if expected.len() != actual.len() {
        findings.push(WireDiffFinding {
            exchange_index: 0,
            category: WireDiffCategory::ExchangeCountMismatch,
            location: "exchanges.len".to_string(),
            expected: expected.len().to_string(),
            actual: actual.len().to_string(),
        });
    }

    let count = expected.len().min(actual.len());
    for i in 0..count {
        let exp = &expected[i];
        let act = &actual[i];

        if exp.request.method != act.request.method {
            findings.push(WireDiffFinding {
                exchange_index: i,
                category: WireDiffCategory::MethodMismatch,
                location: "request.method".to_string(),
                expected: exp.request.method.clone(),
                actual: act.request.method.clone(),
            });
        }

        let exp_target = normalize_target(&exp.request.url, &norm);
        let act_target = normalize_target(&act.request.url, &norm);
        if exp_target != act_target {
            findings.push(WireDiffFinding {
                exchange_index: i,
                category: WireDiffCategory::UrlOrQueryMismatch,
                location: "request.target".to_string(),
                expected: exp_target,
                actual: act_target,
            });
        }

        if exp.request.protocol != act.request.protocol {
            findings.push(WireDiffFinding {
                exchange_index: i,
                category: WireDiffCategory::ProtocolMismatch,
                location: "request.protocol".to_string(),
                expected: format!("{:?}", exp.request.protocol),
                actual: format!("{:?}", act.request.protocol),
            });
        }

        diff_headers(
            i,
            "request.headers",
            &exp.request.headers,
            &act.request.headers,
            &norm,
            &mut findings,
        );

        if exp.request.content_encoding != act.request.content_encoding {
            findings.push(WireDiffFinding {
                exchange_index: i,
                category: WireDiffCategory::ContentEncodingMismatch,
                location: "request.content_encoding".to_string(),
                expected: format!("{:?}", exp.request.content_encoding),
                actual: format!("{:?}", act.request.content_encoding),
            });
        }

        diff_bodies(
            i,
            "request.body",
            &exp.request.body,
            &act.request.body,
            &norm,
            &mut findings,
        );

        if exp.response.status != act.response.status {
            findings.push(WireDiffFinding {
                exchange_index: i,
                category: WireDiffCategory::StatusMismatch,
                location: "response.status".to_string(),
                expected: exp.response.status.to_string(),
                actual: act.response.status.to_string(),
            });
        }

        diff_headers(
            i,
            "response.headers",
            &exp.response.headers,
            &act.response.headers,
            &norm,
            &mut findings,
        );

        diff_bodies(
            i,
            "response.body",
            &exp.response.body,
            &act.response.body,
            &norm,
            &mut findings,
        );
    }

    WireDiffReport {
        matched: findings.is_empty(),
        exchanges_compared: count,
        findings,
    }
}

fn normalize_target(raw_url: &str, norm: &CompiledNormalizer<'_>) -> String {
    // Compare path + raw query (ignoring scheme/host/port so local replay server matches prod origin).
    if let Ok(parsed) = url::Url::parse(raw_url) {
        match parsed.query() {
            Some(q) => {
                let pq = format!("{}?{q}", parsed.path());
                normalize_text_cow(&pq, norm).into_owned()
            }
            None => normalize_text_cow(parsed.path(), norm).into_owned(),
        }
    } else {
        normalize_text_cow(raw_url, norm).into_owned()
    }
}

fn filter_headers<'a>(
    list: &'a [OrderedHeader],
    cfg: &NormalizerConfig,
) -> Vec<&'a OrderedHeader> {
    list.iter()
        .filter(|h| {
            !(cfg.volatile_headers
                && VOLATILE_HEADERS
                    .iter()
                    .any(|v| h.name.eq_ignore_ascii_case(v)))
        })
        .collect()
}

fn diff_headers(
    idx: usize,
    prefix: &str,
    expected: &[OrderedHeader],
    actual: &[OrderedHeader],
    norm: &CompiledNormalizer<'_>,
    findings: &mut Vec<WireDiffFinding>,
) {
    let cfg = norm.cfg;
    let exp = filter_headers(expected, cfg);
    let act = filter_headers(actual, cfg);

    // Index actual headers by lowercase name (first occurrence wins, matching `.iter().find`).
    let mut act_by_lower: HashMap<String, &OrderedHeader> = HashMap::with_capacity(act.len());
    for ah in &act {
        act_by_lower
            .entry(ah.name.to_ascii_lowercase())
            .or_insert(*ah);
    }

    let mut exp_lower_set: HashSet<String> = HashSet::with_capacity(exp.len());
    // Check missing / value / casing
    for eh in &exp {
        let lower = eh.name.to_ascii_lowercase();
        let matched = act_by_lower.get(&lower).copied();
        exp_lower_set.insert(lower);
        match matched {
            None => findings.push(WireDiffFinding {
                exchange_index: idx,
                category: WireDiffCategory::MissingHeader,
                location: format!("{prefix}.{}", eh.name),
                expected: eh.value.clone(),
                actual: "<missing>".to_string(),
            }),
            Some(ah) => {
                if cfg.strict_header_casing && eh.name != ah.name {
                    findings.push(WireDiffFinding {
                        exchange_index: idx,
                        category: WireDiffCategory::HeaderCasingMismatch,
                        location: format!("{prefix}.{}", eh.name),
                        expected: eh.name.clone(),
                        actual: ah.name.clone(),
                    });
                }
                let ev = normalize_text_cow(&eh.value, norm);
                let av = normalize_text_cow(&ah.value, norm);
                if ev != av {
                    findings.push(WireDiffFinding {
                        exchange_index: idx,
                        category: WireDiffCategory::HeaderValueMismatch,
                        location: format!("{prefix}.{}", eh.name),
                        expected: ev.into_owned(),
                        actual: av.into_owned(),
                    });
                }
            }
        }
    }

    for ah in &act {
        let lower = ah.name.to_ascii_lowercase();
        if !exp_lower_set.contains(&lower) {
            findings.push(WireDiffFinding {
                exchange_index: idx,
                category: WireDiffCategory::ExtraHeader,
                location: format!("{prefix}.{}", ah.name),
                expected: "<absent>".to_string(),
                actual: ah.value.clone(),
            });
        }
    }

    if cfg.strict_header_order && findings.is_empty() {
        let order_matches = exp.len() == act.len()
            && exp
                .iter()
                .zip(act.iter())
                .all(|(e, a)| e.name.eq_ignore_ascii_case(&a.name));
        if !order_matches {
            let exp_order: Vec<String> = exp.iter().map(|h| h.name.to_ascii_lowercase()).collect();
            let act_order: Vec<String> = act.iter().map(|h| h.name.to_ascii_lowercase()).collect();
            findings.push(WireDiffFinding {
                exchange_index: idx,
                category: WireDiffCategory::HeaderOrderMismatch,
                location: prefix.to_string(),
                expected: exp_order.join(", "),
                actual: act_order.join(", "),
            });
        }
    }
}

fn diff_bodies(
    idx: usize,
    location: &str,
    expected: &WireBody,
    actual: &WireBody,
    norm: &CompiledNormalizer<'_>,
    findings: &mut Vec<WireDiffFinding>,
) {
    match (expected, actual) {
        (WireBody::Empty, WireBody::Empty) => {}
        (
            WireBody::Json {
                value: ev,
                raw: eraw,
            },
            WireBody::Json {
                value: av,
                raw: araw,
            },
        ) => {
            if !json_eq_normalized(ev, av, norm) {
                let e_norm = normalize_json(ev, norm);
                let a_norm = normalize_json(av, norm);
                findings.push(WireDiffFinding {
                    exchange_index: idx,
                    category: WireDiffCategory::BodyMismatch,
                    location: location.to_string(),
                    expected: serde_json::to_string(&e_norm).unwrap_or_default(),
                    actual: serde_json::to_string(&a_norm).unwrap_or_default(),
                });
            } else if !norm.cfg.json_key_order
                && let (Some(er), Some(ar)) = (eraw, araw)
                && normalize_text_cow(er, norm) != normalize_text_cow(ar, norm)
            {
                findings.push(WireDiffFinding {
                    exchange_index: idx,
                    category: WireDiffCategory::JsonFormattingOnly,
                    location: location.to_string(),
                    expected: er.clone(),
                    actual: ar.clone(),
                });
            }
        }
        (
            WireBody::Text { text: et, .. },
            WireBody::Text { text: at, .. },
        ) => {
            let en = normalize_text_cow(et, norm);
            let an = normalize_text_cow(at, norm);
            if en != an {
                findings.push(WireDiffFinding {
                    exchange_index: idx,
                    category: WireDiffCategory::BodyMismatch,
                    location: location.to_string(),
                    expected: en.into_owned(),
                    actual: an.into_owned(),
                });
            }
        }
        _ => {
            let es = serde_json::to_string(expected).unwrap_or_default();
            let as_ = serde_json::to_string(actual).unwrap_or_default();
            if normalize_text_cow(&es, norm) != normalize_text_cow(&as_, norm) {
                findings.push(WireDiffFinding {
                    exchange_index: idx,
                    category: WireDiffCategory::BodyMismatch,
                    location: location.to_string(),
                    expected: es,
                    actual: as_,
                });
            }
        }
    }
}

/// Compares two JSON values under text normalization without cloning either tree.
fn json_eq_normalized(
    a: &serde_json::Value,
    b: &serde_json::Value,
    norm: &CompiledNormalizer<'_>,
) -> bool {
    match (a, b) {
        (serde_json::Value::Null, serde_json::Value::Null) => true,
        (serde_json::Value::Bool(x), serde_json::Value::Bool(y)) => x == y,
        (serde_json::Value::Number(x), serde_json::Value::Number(y)) => x == y,
        (serde_json::Value::String(x), serde_json::Value::String(y)) => {
            normalize_text_cow(x, norm) == normalize_text_cow(y, norm)
        }
        (serde_json::Value::Array(xs), serde_json::Value::Array(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| json_eq_normalized(x, y, norm))
        }
        (serde_json::Value::Object(xm), serde_json::Value::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| json_eq_normalized(xv, yv, norm)))
        }
        _ => false,
    }
}

fn normalize_json(val: &serde_json::Value, norm: &CompiledNormalizer<'_>) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => {
            serde_json::Value::String(normalize_text_cow(s, norm).into_owned())
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(|v| normalize_json(v, norm)).collect())
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, serde_json::Value)> = map
                .iter()
                .map(|(k, v)| (k, normalize_json(v, norm)))
                .collect();
            if norm.cfg.json_key_order {
                entries.sort_by(|a, b| a.0.cmp(b.0));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in entries {
                out.insert(k.clone(), v);
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

fn normalize_text_cow<'a>(input: &'a str, norm: &CompiledNormalizer<'_>) -> Cow<'a, str> {
    let mut s = Cow::Borrowed(input);
    if norm.cfg.uuids
        && let Some(re) = UUID_RE.as_ref()
        && let Cow::Owned(replaced) = re.replace_all(s.as_ref(), "<UUID>")
    {
        s = Cow::Owned(replaced);
    }
    if norm.cfg.timestamps
        && let Some(re) = TIMESTAMP_RE.as_ref()
        && let Cow::Owned(replaced) = re.replace_all(s.as_ref(), "<TIMESTAMP>")
    {
        s = Cow::Owned(replaced);
    }
    for (re, placeholder) in &norm.custom {
        if let Cow::Owned(replaced) = re.replace_all(s.as_ref(), placeholder.as_str()) {
            s = Cow::Owned(replaced);
        }
    }
    s
}

/// Double-run noise detector (adopted from `rust-anything`): compares two recordings of the
/// same scenario and returns JSON pointers / header paths that changed between runs.
pub fn detect_double_run_wildcards(run1: &WireExchange, run2: &WireExchange) -> Vec<String> {
    let mut volatile = BTreeSet::new();
    for h1 in &run1.response.headers {
        if let Some(h2) = run2
            .response
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(&h1.name))
            && h1.value != h2.value
        {
            volatile.insert(format!("/response/headers/{}", h1.name.to_ascii_lowercase()));
        }
    }
    if let (
        WireBody::Json { value: v1, .. },
        WireBody::Json { value: v2, .. },
    ) = (&run1.response.body, &run2.response.body)
    {
        collect_volatile_json("/response/body", v1, v2, &mut volatile);
    }
    volatile.into_iter().collect()
}

fn collect_volatile_json(
    pointer: &str,
    v1: &serde_json::Value,
    v2: &serde_json::Value,
    out: &mut BTreeSet<String>,
) {
    match (v1, v2) {
        (serde_json::Value::Object(m1), serde_json::Value::Object(m2)) => {
            for (k, val1) in m1 {
                if let Some(val2) = m2.get(k) {
                    collect_volatile_json(&format!("{pointer}/{k}"), val1, val2, out);
                }
            }
        }
        (serde_json::Value::Array(a1), serde_json::Value::Array(a2)) => {
            for (idx, (i1, i2)) in a1.iter().zip(a2.iter()).enumerate() {
                collect_volatile_json(&format!("{pointer}/{idx}"), i1, i2, out);
            }
        }
        _ if v1 != v2 => {
            out.insert(pointer.to_string());
        }
        _ => {}
    }
}
