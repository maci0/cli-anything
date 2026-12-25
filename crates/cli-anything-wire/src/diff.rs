use cli_anything_ir::{OrderedHeader, WireBody, WireExchange};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::{LazyLock, Mutex};

#[derive(Clone)]
enum CustomPattern {
    Literal(String),
    Regex(Regex),
}

impl CustomPattern {
    fn compile(pattern: &str) -> Option<Self> {
        if is_plain_ascii_literal(pattern) && !pattern.is_empty() {
            Some(Self::Literal(pattern.to_string()))
        } else {
            Regex::new(pattern).ok().map(Self::Regex)
        }
    }

    fn replace_all<'a>(&self, input: &'a str, replacement: &str) -> Cow<'a, str> {
        match self {
            Self::Literal(needle) => replace_literal_cow(input, needle, replacement),
            Self::Regex(re) => re.replace_all(input, regex::NoExpand(replacement)),
        }
    }
}

#[inline]
fn is_plain_ascii_literal(s: &str) -> bool {
    s.bytes().all(|b| {
        b.is_ascii()
            && !matches!(
                b,
                b'\\' | b'.' | b'+' | b'*' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'|' | b'^' | b'$'
            )
    })
}

fn replace_literal_cow<'a>(input: &'a str, needle: &str, replacement: &str) -> Cow<'a, str> {
    let haystack = input.as_bytes();
    let needle_bytes = needle.as_bytes();
    let Some(first) = memchr::memmem::find(haystack, needle_bytes) else {
        return Cow::Borrowed(input);
    };
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut pos = first;
    loop {
        out.push_str(&input[cursor..pos]);
        out.push_str(replacement);
        cursor = pos + needle_bytes.len();
        match memchr::memmem::find(&haystack[cursor..], needle_bytes) {
            Some(rel) => pos = cursor + rel,
            None => break,
        }
    }
    out.push_str(&input[cursor..]);
    Cow::Owned(out)
}

const CUSTOM_REGEX_CACHE_LIMIT: usize = 256;

static CUSTOM_PATTERN_CACHE: LazyLock<Mutex<HashMap<String, Option<CustomPattern>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn get_or_compile_custom(pattern: &str) -> Option<CustomPattern> {
    if let Ok(cache) = CUSTOM_PATTERN_CACHE.lock()
        && let Some(entry) = cache.get(pattern)
    {
        return entry.clone();
    }
    let compiled = CustomPattern::compile(pattern);
    if let Ok(mut cache) = CUSTOM_PATTERN_CACHE.lock() {
        if cache.len() >= CUSTOM_REGEX_CACHE_LIMIT {
            cache.clear();
        }
        cache.insert(pattern.to_string(), compiled.clone());
    }
    compiled
}

struct CompiledNormalizer<'a> {
    cfg: &'a NormalizerConfig,
    custom: Vec<(CustomPattern, String)>,
}

impl<'a> CompiledNormalizer<'a> {
    fn new(cfg: &'a NormalizerConfig) -> Self {
        if cfg.custom_regexes.is_empty() {
            return Self {
                cfg,
                custom: Vec::new(),
            };
        }
        let mut custom = Vec::with_capacity(cfg.custom_regexes.len());
        for (name, pattern) in &cfg.custom_regexes {
            if let Some(pat) = get_or_compile_custom(pattern) {
                custom.push((pat, format!("<{name}>")));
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

        if exp.request.url != act.request.url {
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

#[inline]
fn is_volatile_header(name: &str) -> bool {
    match name.len() {
        3 => name.eq_ignore_ascii_case("age") || name.eq_ignore_ascii_case("via"),
        4 => name.eq_ignore_ascii_case("date") || name.eq_ignore_ascii_case("host"),
        6 => name.eq_ignore_ascii_case("cf-ray"),
        10 => name.eq_ignore_ascii_case("x-trace-id") || name.eq_ignore_ascii_case("connection"),
        12 => name.eq_ignore_ascii_case("x-request-id"),
        13 => name.eq_ignore_ascii_case("server-timing"),
        14 => name.eq_ignore_ascii_case("content-length"),
        15 => name.eq_ignore_ascii_case("x-amzn-trace-id"),
        _ => false,
    }
}

#[derive(Clone, Copy)]
struct AsciiCi<'a>(&'a str);

impl PartialEq for AsciiCi<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Eq for AsciiCi<'_> {}

impl Hash for AsciiCi<'_> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        for &b in self.0.as_bytes() {
            state.write_u8(b.to_ascii_lowercase());
        }
        state.write_u8(0xff);
    }
}

fn filter_headers<'a>(
    list: &'a [OrderedHeader],
    cfg: &NormalizerConfig,
) -> Vec<&'a OrderedHeader> {
    let mut out = Vec::with_capacity(list.len());
    for h in list {
        if !(cfg.volatile_headers && is_volatile_header(&h.name)) {
            out.push(h);
        }
    }
    out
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
    let findings_before = findings.len();

    // Zero-allocation fast path when expected and actual headers have identical length,
    // no volatile headers (or both skip the same indices), distinct names, and matching values.
    if expected.len() == actual.len() && !cfg.volatile_headers {
        let all_match_in_order = expected.iter().zip(actual.iter()).all(|(e, a)| {
            let name_ok = if cfg.strict_header_casing {
                e.name == a.name
            } else {
                e.name.eq_ignore_ascii_case(&a.name)
            };
            name_ok
                && (e.value == a.value
                    || normalize_text_cow(&e.value, norm) == normalize_text_cow(&a.value, norm))
        });
        if all_match_in_order && expected.len() <= 32 {
            let has_dup = expected.len() > 1
                && (1..expected.len()).any(|i| {
                    expected[..i]
                        .iter()
                        .any(|prev| prev.name.eq_ignore_ascii_case(&expected[i].name))
                });
            if !has_dup {
                return;
            }
        }
    }

    let exp = filter_headers(expected, cfg);
    let act = filter_headers(actual, cfg);

    // Zero-HashMap fast path when filtered headers match in order and have distinct names.
    if exp.len() == act.len() {
        let all_match_in_order = exp.iter().zip(act.iter()).all(|(e, a)| {
            let name_ok = if cfg.strict_header_casing {
                e.name == a.name
            } else {
                e.name.eq_ignore_ascii_case(&a.name)
            };
            name_ok
                && (e.value == a.value
                    || normalize_text_cow(&e.value, norm) == normalize_text_cow(&a.value, norm))
        });
        if all_match_in_order && exp.len() <= 32 {
            let has_dup = exp.len() > 1
                && (1..exp.len()).any(|i| {
                    exp[..i]
                        .iter()
                        .any(|prev| prev.name.eq_ignore_ascii_case(&exp[i].name))
                });
            if !has_dup {
                return;
            }
        }
    }

    // Index actual headers by ASCII-case-insensitive name, preserving all occurrences for duplicates.
    let mut act_by_lower: HashMap<AsciiCi<'_>, Vec<usize>> = HashMap::with_capacity(act.len());
    for (i, &ah) in act.iter().enumerate() {
        act_by_lower.entry(AsciiCi(&ah.name)).or_default().push(i);
    }
    let mut act_used = vec![false; act.len()];

    // Check missing / value / casing
    for &eh in &exp {
        let key = AsciiCi(&eh.name);
        let matched_idx = act_by_lower.get(&key).and_then(|indices| {
            let mut first_unused = None;
            let mut value_match = None;
            for &i in indices {
                if act_used[i] {
                    continue;
                }
                if first_unused.is_none() {
                    first_unused = Some(i);
                }
                let ah = act[i];
                let val_eq = eh.value == ah.value
                    || normalize_text_cow(&eh.value, norm) == normalize_text_cow(&ah.value, norm);
                if val_eq {
                    if !cfg.strict_header_casing || eh.name == ah.name {
                        return Some(i);
                    }
                    if value_match.is_none() {
                        value_match = Some(i);
                    }
                }
            }
            value_match.or(first_unused)
        });
        match matched_idx {
            None => findings.push(WireDiffFinding {
                exchange_index: idx,
                category: WireDiffCategory::MissingHeader,
                location: format!("{prefix}.{}", eh.name),
                expected: eh.value.clone(),
                actual: "<missing>".to_string(),
            }),
            Some(ai) => {
                act_used[ai] = true;
                let ah = act[ai];
                if cfg.strict_header_casing && eh.name != ah.name {
                    findings.push(WireDiffFinding {
                        exchange_index: idx,
                        category: WireDiffCategory::HeaderCasingMismatch,
                        location: format!("{prefix}.{}", eh.name),
                        expected: eh.name.clone(),
                        actual: ah.name.clone(),
                    });
                }
                if eh.value != ah.value {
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
    }

    for (i, &ah) in act.iter().enumerate() {
        if !act_used[i] {
            findings.push(WireDiffFinding {
                exchange_index: idx,
                category: WireDiffCategory::ExtraHeader,
                location: format!("{prefix}.{}", ah.name),
                expected: "<absent>".to_string(),
                actual: ah.value.clone(),
            });
        }
    }

    if cfg.strict_header_order && findings.len() == findings_before {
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
                && er != ar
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
            if et != at {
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
        }
        _ => {
            let es = serde_json::to_string(expected).unwrap_or_default();
            let as_ = serde_json::to_string(actual).unwrap_or_default();
            if es != as_ && normalize_text_cow(&es, norm) != normalize_text_cow(&as_, norm) {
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
            x == y || normalize_text_cow(x, norm) == normalize_text_cow(y, norm)
        }
        (serde_json::Value::Array(xs), serde_json::Value::Array(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| json_eq_normalized(x, y, norm))
        }
        (serde_json::Value::Object(xm), serde_json::Value::Object(ym)) => {
            if xm.len() != ym.len() {
                return false;
            }
            // Fast path when both maps yield keys in the same iteration order (always true for
            // serde_json's default BTreeMap, and common with preserve_order/IndexMap); fall back
            // to ym.get(k) for remaining entries from `idx` onward if iteration order diverges.
            for (idx, ((kx, xv), (ky, yv))) in xm.iter().zip(ym.iter()).enumerate() {
                if kx == ky {
                    if !json_eq_normalized(xv, yv, norm) {
                        return false;
                    }
                } else {
                    return xm.iter().skip(idx).all(|(k, v)| {
                        ym.get(k).is_some_and(|yv2| json_eq_normalized(v, yv2, norm))
                    });
                }
            }
            true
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

#[inline]
fn is_uuid_at(bytes: &[u8], start: usize) -> bool {
    if start + 36 > bytes.len() {
        return false;
    }
    let s = &bytes[start..start + 36];
    s[8] == b'-'
        && s[13] == b'-'
        && s[18] == b'-'
        && s[23] == b'-'
        && s[0..8].iter().all(u8::is_ascii_hexdigit)
        && s[9..13].iter().all(u8::is_ascii_hexdigit)
        && s[14..18].iter().all(u8::is_ascii_hexdigit)
        && s[19..23].iter().all(u8::is_ascii_hexdigit)
        && s[24..36].iter().all(u8::is_ascii_hexdigit)
}

fn replace_uuids_cow<'a>(input: &'a str) -> Cow<'a, str> {
    let bytes = input.as_bytes();
    if bytes.len() < 36 {
        return Cow::Borrowed(input);
    }
    let mut out: Option<String> = None;
    let mut cursor = 0usize;
    let mut search = 8usize;
    while search + 28 <= bytes.len() {
        let Some(rel) = memchr::memchr(b'-', &bytes[search..]) else {
            break;
        };
        let dash = search + rel;
        let start = dash - 8;
        if start >= cursor && is_uuid_at(bytes, start) {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[cursor..start]);
            buf.push_str("<UUID>");
            cursor = start + 36;
            search = cursor + 8;
        } else {
            search = dash + 1;
        }
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&input[cursor..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

#[inline]
fn match_timestamp_at(bytes: &[u8], start: usize) -> Option<usize> {
    // Pattern: \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})
    if start + 20 > bytes.len() {
        return None;
    }
    if bytes[start + 4] != b'-'
        || bytes[start + 7] != b'-'
        || bytes[start + 10] != b'T'
        || bytes[start + 13] != b':'
        || bytes[start + 16] != b':'
    {
        return None;
    }
    if !(bytes[start].is_ascii_digit()
        && bytes[start + 1].is_ascii_digit()
        && bytes[start + 2].is_ascii_digit()
        && bytes[start + 3].is_ascii_digit()
        && bytes[start + 5].is_ascii_digit()
        && bytes[start + 6].is_ascii_digit()
        && bytes[start + 8].is_ascii_digit()
        && bytes[start + 9].is_ascii_digit()
        && bytes[start + 11].is_ascii_digit()
        && bytes[start + 12].is_ascii_digit()
        && bytes[start + 14].is_ascii_digit()
        && bytes[start + 15].is_ascii_digit()
        && bytes[start + 17].is_ascii_digit()
        && bytes[start + 18].is_ascii_digit())
    {
        return None;
    }
    let mut p = start + 19;
    if p < bytes.len() && bytes[p] == b'.' {
        p += 1;
        if p >= bytes.len() || !bytes[p].is_ascii_digit() {
            return None;
        }
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            p += 1;
        }
    }
    if p >= bytes.len() {
        return None;
    }
    if bytes[p] == b'Z' {
        return Some(p + 1);
    }
    if (bytes[p] == b'+' || bytes[p] == b'-')
        && p + 6 <= bytes.len()
        && bytes[p + 1].is_ascii_digit()
        && bytes[p + 2].is_ascii_digit()
        && bytes[p + 3] == b':'
        && bytes[p + 4].is_ascii_digit()
        && bytes[p + 5].is_ascii_digit()
    {
        return Some(p + 6);
    }
    None
}

fn replace_timestamps_cow<'a>(input: &'a str) -> Cow<'a, str> {
    let bytes = input.as_bytes();
    if bytes.len() < 20 {
        return Cow::Borrowed(input);
    }
    let mut out: Option<String> = None;
    let mut cursor = 0usize;
    let mut search = 10usize;
    while search + 10 <= bytes.len() {
        let Some(rel) = memchr::memchr(b'T', &bytes[search..]) else {
            break;
        };
        let t_pos = search + rel;
        let start = t_pos - 10;
        if start >= cursor
            && let Some(end) = match_timestamp_at(bytes, start)
        {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[cursor..start]);
            buf.push_str("<TIMESTAMP>");
            cursor = end;
            search = cursor + 10;
        } else {
            search = t_pos + 1;
        }
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&input[cursor..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

fn normalize_text_cow<'a>(input: &'a str, norm: &CompiledNormalizer<'_>) -> Cow<'a, str> {
    let mut s = Cow::Borrowed(input);
    if norm.cfg.uuids
        && let Cow::Owned(replaced) = replace_uuids_cow(s.as_ref())
    {
        s = Cow::Owned(replaced);
    }
    if norm.cfg.timestamps
        && let Cow::Owned(replaced) = replace_timestamps_cow(s.as_ref())
    {
        s = Cow::Owned(replaced);
    }
    for (pat, placeholder) in &norm.custom {
        if let Cow::Owned(replaced) = pat.replace_all(s.as_ref(), placeholder.as_str()) {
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
        let mut path_buf = String::from("/response/body");
        collect_volatile_json(&mut path_buf, v1, v2, &mut volatile);
    }
    volatile.into_iter().collect()
}

fn collect_volatile_json(
    pointer: &mut String,
    v1: &serde_json::Value,
    v2: &serde_json::Value,
    out: &mut BTreeSet<String>,
) {
    match (v1, v2) {
        (serde_json::Value::Object(m1), serde_json::Value::Object(m2)) => {
            let base_len = pointer.len();
            for (k, val1) in m1 {
                if let Some(val2) = m2.get(k) {
                    pointer.push('/');
                    pointer.push_str(k);
                    collect_volatile_json(pointer, val1, val2, out);
                    pointer.truncate(base_len);
                }
            }
        }
        (serde_json::Value::Array(a1), serde_json::Value::Array(a2)) => {
            let base_len = pointer.len();
            for (idx, (i1, i2)) in a1.iter().zip(a2.iter()).enumerate() {
                use std::fmt::Write as _;
                pointer.push('/');
                let _ = write!(pointer, "{idx}");
                collect_volatile_json(pointer, i1, i2, out);
                pointer.truncate(base_len);
            }
        }
        _ if v1 != v2 => {
            out.insert(pointer.clone());
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_and_timestamp_byte_validators_match_expected_forms() {
        let cfg = NormalizerConfig {
            custom_regexes: vec![
                ("TRACE".to_string(), r"trace_id_\d+".to_string()),
                ("LIT".to_string(), "exact_marker".to_string()),
            ],
            ..Default::default()
        };
        let norm = CompiledNormalizer::new(&cfg);

        assert_eq!(
            normalize_text_cow("id=550e8400-e29b-41d4-a716-446655440000!", &norm),
            "id=<UUID>!"
        );
        assert_eq!(
            normalize_text_cow("bad=550e8400-e29b-41d4-a716-44665544000g", &norm),
            "bad=550e8400-e29b-41d4-a716-44665544000g"
        );
        assert_eq!(
            normalize_text_cow("t1=2026-12-22T12:34:56Z t2=2026-12-22T12:34:56.789+08:00", &norm),
            "t1=<TIMESTAMP> t2=<TIMESTAMP>"
        );
        assert_eq!(
            normalize_text_cow("a trace_id_42 and exact_marker end", &norm),
            "a <TRACE> and <LIT> end"
        );
    }

    #[test]
    fn custom_regex_replacement_does_not_expand_dollar_groups() {
        let cfg = NormalizerConfig {
            custom_regexes: vec![("USD$1".to_string(), r"amt_(\d+)".to_string())],
            ..Default::default()
        };
        let norm = CompiledNormalizer::new(&cfg);
        assert_eq!(normalize_text_cow("total=amt_99", &norm), "total=<USD$1>");
    }

    #[test]
    fn diff_headers_handles_duplicates_and_scoped_strict_order() {
        let cfg = NormalizerConfig {
            strict_header_order: true,
            ..Default::default()
        };
        let norm = CompiledNormalizer::new(&cfg);

        // Duplicate Set-Cookie headers matching in order should yield 0 findings.
        let exp = vec![
            OrderedHeader::new("Set-Cookie", "a=1"),
            OrderedHeader::new("Set-Cookie", "b=2"),
        ];
        let act = vec![
            OrderedHeader::new("Set-Cookie", "a=1"),
            OrderedHeader::new("Set-Cookie", "b=2"),
        ];
        let mut findings = Vec::new();
        diff_headers(0, "response.headers", &exp, &act, &norm, &mut findings);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");

        // Extra duplicate header is reported as ExtraHeader.
        let act_extra = vec![
            OrderedHeader::new("Set-Cookie", "a=1"),
            OrderedHeader::new("Set-Cookie", "b=2"),
            OrderedHeader::new("Set-Cookie", "c=3"),
        ];
        findings.clear();
        diff_headers(0, "response.headers", &exp, &act_extra, &norm, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, WireDiffCategory::ExtraHeader);

        // Pre-existing findings from earlier sections must not suppress strict_header_order.
        let mut prior = vec![WireDiffFinding {
            exchange_index: 0,
            category: WireDiffCategory::StatusMismatch,
            location: "response.status".to_string(),
            expected: "200".to_string(),
            actual: "201".to_string(),
        }];
        let exp_ord = vec![
            OrderedHeader::new("X-A", "1"),
            OrderedHeader::new("X-B", "2"),
        ];
        let act_ord = vec![
            OrderedHeader::new("X-B", "2"),
            OrderedHeader::new("X-A", "1"),
        ];
        diff_headers(0, "response.headers", &exp_ord, &act_ord, &norm, &mut prior);
        assert!(
            prior
                .iter()
                .any(|f| f.category == WireDiffCategory::HeaderOrderMismatch),
            "expected HeaderOrderMismatch despite prior finding: {prior:?}"
        );
    }

    #[test]
    fn json_eq_normalized_handles_divergent_key_order() {
        let cfg = NormalizerConfig::default();
        let norm = CompiledNormalizer::new(&cfg);
        let a = serde_json::json!({"a": 1, "b": "2026-12-22T12:34:56Z", "c": 3});
        let b = serde_json::json!({"a": 1, "c": 3, "b": "2026-12-23T01:02:03Z"});
        let c = serde_json::json!({"a": 1, "c": 4, "b": "2026-12-23T01:02:03Z"});
        assert!(json_eq_normalized(&a, &b, &norm));
        assert!(!json_eq_normalized(&a, &c, &norm));
    }
}
