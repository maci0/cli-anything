use cli_anything_ir::{OrderedHeader, RedactionRecord, WireBody, WireExchange};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// Deterministic session-scoped secret scrubber applied BEFORE captured frames hit disk.
///
/// Identical secret values map to identical placeholders within a session so dataflow
/// correlation across multi-step cassettes remains intact while zero secret bytes leak.
#[derive(Debug, Default)]
pub struct Redactor {
    counter: usize,
    value_map: BTreeMap<String, String>,
}

#[inline]
fn is_sensitive_header_ci(name: &str) -> bool {
    match name.len() {
        6 => name.eq_ignore_ascii_case("cookie"),
        7 => name.eq_ignore_ascii_case("api-key"),
        9 => name.eq_ignore_ascii_case("x-api-key"),
        10 => name.eq_ignore_ascii_case("set-cookie"),
        12 => {
            name.eq_ignore_ascii_case("x-auth-token")
                || name.eq_ignore_ascii_case("x-csrf-token")
                || name.eq_ignore_ascii_case("x-xsrf-token")
        }
        13 => name.eq_ignore_ascii_case("authorization"),
        19 => name.eq_ignore_ascii_case("proxy-authorization"),
        20 => name.eq_ignore_ascii_case("x-amz-security-token"),
        _ => false,
    }
}

#[inline]
fn is_sensitive_key_ci(name: &str) -> bool {
    match name.len() {
        5 => name.eq_ignore_ascii_case("token"),
        6 => {
            name.eq_ignore_ascii_case("passwd")
                || name.eq_ignore_ascii_case("secret")
                || name.eq_ignore_ascii_case("apikey")
        }
        7 => name.eq_ignore_ascii_case("api_key"),
        8 => name.eq_ignore_ascii_case("password") || name.eq_ignore_ascii_case("id_token"),
        11 => name.eq_ignore_ascii_case("private_key"),
        12 => name.eq_ignore_ascii_case("access_token"),
        13 => {
            name.eq_ignore_ascii_case("client_secret")
                || name.eq_ignore_ascii_case("refresh_token")
        }
        _ => false,
    }
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    fn placeholder_for(&mut self, category: &str, raw: &str) -> String {
        if let Some(existing) = self.value_map.get(raw) {
            return existing.clone();
        }
        self.counter += 1;
        let token = format!("<REDACTED:{}:{}>", category.to_ascii_uppercase(), self.counter);
        self.value_map.insert(raw.to_string(), token.clone());
        token
    }

    /// Scrubs sensitive headers, query parameters, and body fields from a [`WireExchange`].
    pub fn scrub_exchange(&mut self, exchange: &mut WireExchange) {
        let mut records = Vec::new();
        self.scrub_headers("request.headers", &mut exchange.request.headers, &mut records);
        self.scrub_headers("response.headers", &mut exchange.response.headers, &mut records);
        self.scrub_url_query(&mut exchange.request.url, &mut records);
        self.scrub_body("request.body", &mut exchange.request.body, &mut records);
        self.scrub_body("response.body", &mut exchange.response.body, &mut records);
        exchange.redactions.extend(records);
    }

    fn scrub_headers(
        &mut self,
        prefix: &str,
        headers: &mut [OrderedHeader],
        records: &mut Vec<RedactionRecord>,
    ) {
        for h in headers.iter_mut() {
            if is_sensitive_header_ci(&h.name) {
                if h.name.eq_ignore_ascii_case("authorization")
                    || h.name.eq_ignore_ascii_case("proxy-authorization")
                {
                    let (scheme, raw) = match h.value.split_once(' ') {
                        Some((s, r)) => (Some(s), r.trim_start()),
                        None => (None, h.value.trim_start()),
                    };
                    if !raw.starts_with("<REDACTED:") {
                        let cat = if scheme.is_some_and(|s| s.trim().eq_ignore_ascii_case("bearer"))
                        {
                            "BEARER"
                        } else {
                            "AUTH"
                        };
                        let ph = self.placeholder_for(cat, raw);
                        h.value = match scheme {
                            Some(s) => format!("{s} {ph}"),
                            None => ph.clone(),
                        };
                        records.push(RedactionRecord {
                            location: format!("{prefix}.{}", h.name),
                            category: cat.to_ascii_lowercase(),
                            placeholder: ph,
                        });
                    }
                } else if !h.value.trim_start().starts_with("<REDACTED:") {
                    let cat = if h.name.len() == 6 || h.name.len() == 10 {
                        "COOKIE"
                    } else {
                        "HEADER"
                    };
                    let ph = self.placeholder_for(cat, &h.value);
                    h.value = ph.clone();
                    records.push(RedactionRecord {
                        location: format!("{prefix}.{}", h.name),
                        category: cat.to_ascii_lowercase(),
                        placeholder: ph,
                    });
                }
            } else if looks_like_jwt(&h.value) {
                let ph = self.placeholder_for("JWT", &h.value);
                h.value = ph.clone();
                records.push(RedactionRecord {
                    location: format!("{prefix}.{}", h.name),
                    category: "jwt".to_string(),
                    placeholder: ph,
                });
            }
        }
    }

    fn scrub_url_query(&mut self, url_str: &mut String, records: &mut Vec<RedactionRecord>) {
        if !url_str.as_bytes().contains(&b'?') && !url_str.as_bytes().contains(&b'@') {
            return;
        }
        let Ok(mut parsed) = url::Url::parse(url_str) else {
            return;
        };
        let mut changed = false;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let userinfo_raw = match parsed.password() {
                Some(pw) => format!("{}:{pw}", parsed.username()),
                None => parsed.username().to_string(),
            };
            let ph = self.placeholder_for("URL_USERINFO", &userinfo_raw);
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            records.push(RedactionRecord {
                location: "request.url.userinfo".to_string(),
                category: "url_userinfo".to_string(),
                placeholder: ph,
            });
            changed = true;
        }
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if !pairs.is_empty() {
            let mut query_changed = false;
            let mut new_pairs = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                if (is_sensitive_key_ci(&k) || looks_like_jwt(&v)) && !v.starts_with("<REDACTED:")
                {
                    let ph = self.placeholder_for("QUERY_SECRET", &v);
                    records.push(RedactionRecord {
                        location: format!("request.query.{k}"),
                        category: "query_secret".to_string(),
                        placeholder: ph.clone(),
                    });
                    new_pairs.push((k, ph));
                    query_changed = true;
                } else {
                    new_pairs.push((k, v));
                }
            }
            if query_changed {
                parsed.query_pairs_mut().clear().extend_pairs(new_pairs);
                changed = true;
            }
        }
        if changed {
            *url_str = parsed.to_string();
        }
    }

    fn scrub_body(
        &mut self,
        prefix: &str,
        body: &mut WireBody,
        records: &mut Vec<RedactionRecord>,
    ) {
        match body {
            WireBody::Json { value, raw } => {
                let before = records.len();
                let mut path_buf = prefix.to_string();
                self.scrub_json_value(&mut path_buf, value, records);
                if records.len() > before {
                    *raw = serde_json::to_string(value).ok();
                }
            }
            WireBody::FormUrlEncoded { fields, raw } => {
                let before = records.len();
                for (k, v) in fields.iter_mut() {
                    if is_sensitive_key_ci(k) && !v.starts_with("<REDACTED:") {
                        let ph = self.placeholder_for("FORM_SECRET", v);
                        *v = ph.clone();
                        records.push(RedactionRecord {
                            location: format!("{prefix}.{k}"),
                            category: "form_secret".to_string(),
                            placeholder: ph,
                        });
                    }
                }
                if records.len() > before {
                    let encoded = url::form_urlencoded::Serializer::new(String::new())
                        .extend_pairs(fields.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                        .finish();
                    *raw = Some(encoded);
                }
            }
            WireBody::Text { text, .. } if looks_like_jwt(text) => {
                let ph = self.placeholder_for("JWT", text);
                *text = ph.clone();
                records.push(RedactionRecord {
                    location: prefix.to_string(),
                    category: "jwt".to_string(),
                    placeholder: ph,
                });
            }
            _ => {}
        }
    }

    fn scrub_json_value(
        &mut self,
        path: &mut String,
        value: &mut serde_json::Value,
        records: &mut Vec<RedactionRecord>,
    ) {
        match value {
            serde_json::Value::Object(map) => {
                let base_len = path.len();
                for (k, v) in map.iter_mut() {
                    path.push('.');
                    path.push_str(k);
                    if is_sensitive_key_ci(k) {
                        match v {
                            serde_json::Value::String(s) => {
                                if !s.is_empty() && !s.starts_with("<REDACTED:") {
                                    let ph = self.placeholder_for("SECRET", s);
                                    *s = ph.clone();
                                    records.push(RedactionRecord {
                                        location: path.clone(),
                                        category: "json_secret".to_string(),
                                        placeholder: ph,
                                    });
                                }
                            }
                            serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                                self.scrub_json_value(path, v, records);
                            }
                            _ => {}
                        }
                    } else {
                        self.scrub_json_value(path, v, records);
                    }
                    path.truncate(base_len);
                }
            }
            serde_json::Value::Array(items) => {
                let base_len = path.len();
                for (idx, item) in items.iter_mut().enumerate() {
                    use std::fmt::Write as _;
                    let _ = write!(path, "[{idx}]");
                    self.scrub_json_value(path, item, records);
                    path.truncate(base_len);
                }
            }
            serde_json::Value::String(s) if looks_like_jwt(s) && !s.starts_with("<REDACTED:") => {
                let ph = self.placeholder_for("JWT", s);
                *s = ph.clone();
                records.push(RedactionRecord {
                    location: path.clone(),
                    category: "jwt".to_string(),
                    placeholder: ph,
                });
            }
            _ => {}
        }
    }
}

#[inline]
fn looks_like_jwt(s: &str) -> bool {
    let trimmed = s.trim();
    if !trimmed.starts_with("eyJ") {
        return false;
    }
    let mut parts = trimmed.split('.');
    let Some(p0) = parts.next() else {
        return false;
    };
    let Some(p1) = parts.next() else {
        return false;
    };
    let Some(_p2) = parts.next() else {
        return false;
    };
    parts.next().is_none() && p0.len() >= 8 && p1.len() >= 8
}

// ---------------------------------------------------------------------------
// Byte-class helpers (pure arithmetic for LLVM auto-vectorization)
// ---------------------------------------------------------------------------

#[inline]
fn is_clean_ascii_byte(b: u8, strip_newlines_tabs: bool) -> bool {
    if strip_newlines_tabs {
        b.wrapping_sub(0x20) < 0x5f
    } else {
        b.wrapping_sub(0x20) < 0x5f || b == b'\n' || b == b'\r' || b == b'\t'
    }
}

const BC_B64URL: u8 = 1 << 0;
const BC_WORD: u8 = 1 << 1;
const BC_WS: u8 = 1 << 2;
const BC_EMAIL_LOCAL: u8 = 1 << 3;
const BC_EMAIL_DOM: u8 = 1 << 4;
const BC_AUTH_VAL: u8 = 1 << 5;

const BYTE_CLASS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let is_alnum = b.is_ascii_alphanumeric();
        let is_ws = matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
        let mut mask = 0u8;
        if is_alnum || b == b'_' || b == b'-' {
            mask |= BC_B64URL;
        }
        if is_alnum || b == b'_' {
            mask |= BC_WORD;
        }
        if is_ws {
            mask |= BC_WS;
        }
        if is_alnum || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-') {
            mask |= BC_EMAIL_LOCAL;
        }
        if is_alnum || b == b'.' || b == b'-' {
            mask |= BC_EMAIL_DOM;
        }
        if !is_ws && b != b',' && b != b';' {
            mask |= BC_AUTH_VAL;
        }
        t[i] = mask;
        i += 1;
    }
    t
};

#[inline]
fn is_b64url_byte(b: u8) -> bool {
    (BYTE_CLASS[b as usize] & BC_B64URL) != 0
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    (BYTE_CLASS[b as usize] & BC_WORD) != 0
}

#[inline]
fn is_ascii_ws(b: u8) -> bool {
    (BYTE_CLASS[b as usize] & BC_WS) != 0
}

#[inline]
fn is_email_local_byte(b: u8) -> bool {
    (BYTE_CLASS[b as usize] & BC_EMAIL_LOCAL) != 0
}

#[inline]
fn is_email_domain_byte(b: u8) -> bool {
    (BYTE_CLASS[b as usize] & BC_EMAIL_DOM) != 0
}

#[inline]
fn is_auth_val_byte(b: u8) -> bool {
    (BYTE_CLASS[b as usize] & BC_AUTH_VAL) != 0
}

// ---------------------------------------------------------------------------
// Hand-written secret pattern validators
// ---------------------------------------------------------------------------

#[inline]
fn match_jwt_at(bytes: &[u8], start: usize) -> Option<usize> {
    // eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*
    if start + 23 > bytes.len() || &bytes[start..start + 3] != b"eyJ" {
        return None;
    }
    let seg1_start = start + 3;
    let seg1_len = bytes[seg1_start..]
        .iter()
        .take_while(|&&b| is_b64url_byte(b))
        .count();
    let p = seg1_start + seg1_len;
    if seg1_len < 10 || p >= bytes.len() || bytes[p] != b'.' {
        return None;
    }
    let seg2_start = p + 1;
    let seg2_len = bytes[seg2_start..]
        .iter()
        .take_while(|&&b| is_b64url_byte(b))
        .count();
    let p = seg2_start + seg2_len;
    if seg2_len < 8 || p >= bytes.len() || bytes[p] != b'.' {
        return None;
    }
    let seg3_start = p + 1;
    let seg3_len = bytes[seg3_start..]
        .iter()
        .take_while(|&&b| is_b64url_byte(b))
        .count();
    Some(seg3_start + seg3_len)
}

#[inline]
fn match_gh_token_at(bytes: &[u8], start: usize) -> Option<usize> {
    // gh[pousr]_[A-Za-z0-9]{20,}
    if start + 24 > bytes.len()
        || bytes[start] != b'g'
        || bytes[start + 1] != b'h'
        || !matches!(bytes[start + 2], b'p' | b'o' | b'u' | b's' | b'r')
        || bytes[start + 3] != b'_'
    {
        return None;
    }
    let mut p = start + 4;
    while p < bytes.len() && bytes[p].is_ascii_alphanumeric() {
        p += 1;
    }
    if p - (start + 4) >= 20 { Some(p) } else { None }
}

#[inline]
fn match_github_pat_at(bytes: &[u8], start: usize) -> Option<usize> {
    // github_pat_[A-Za-z0-9_]{20,}
    const PFX: &[u8] = b"github_pat_";
    if start + PFX.len() + 20 > bytes.len() || &bytes[start..start + PFX.len()] != PFX {
        return None;
    }
    let mut p = start + PFX.len();
    while p < bytes.len() && is_word_byte(bytes[p]) {
        p += 1;
    }
    if p - (start + PFX.len()) >= 20 {
        Some(p)
    } else {
        None
    }
}

#[inline]
fn match_akia_at(bytes: &[u8], start: usize) -> Option<usize> {
    // AKIA[0-9A-Z]{16}
    if start + 20 > bytes.len() || &bytes[start..start + 4] != b"AKIA" {
        return None;
    }
    if bytes[start + 4..start + 20]
        .iter()
        .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
    {
        Some(start + 20)
    } else {
        None
    }
}

#[inline]
fn match_stripe_key_at(bytes: &[u8], start: usize, live_only: bool) -> Option<usize> {
    // sk_(?:live|test)_[A-Za-z0-9]{16,}
    if start + 24 > bytes.len() {
        return None;
    }
    let slice = &bytes[start..start + 8];
    let ok = if live_only {
        slice == b"sk_live_"
    } else {
        slice == b"sk_live_" || slice == b"sk_test_"
    };
    if !ok {
        return None;
    }
    let mut p = start + 8;
    while p < bytes.len() && bytes[p].is_ascii_alphanumeric() {
        p += 1;
    }
    if p - (start + 8) >= 16 { Some(p) } else { None }
}

#[inline]
fn match_sk_dash_at(bytes: &[u8], start: usize) -> Option<usize> {
    // sk-[A-Za-z0-9_-]{20,}
    if start + 23 > bytes.len() || &bytes[start..start + 3] != b"sk-" {
        return None;
    }
    let mut p = start + 3;
    while p < bytes.len() && is_b64url_byte(bytes[p]) {
        p += 1;
    }
    if p - (start + 3) >= 20 { Some(p) } else { None }
}

#[inline]
fn match_slack_token_at(bytes: &[u8], start: usize) -> Option<usize> {
    // xox[baprs]-[A-Za-z0-9-]{10,}
    if start + 15 > bytes.len()
        || &bytes[start..start + 3] != b"xox"
        || !matches!(bytes[start + 3], b'b' | b'a' | b'p' | b'r' | b's')
        || bytes[start + 4] != b'-'
    {
        return None;
    }
    let mut p = start + 5;
    while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'-') {
        p += 1;
    }
    if p - (start + 5) >= 10 { Some(p) } else { None }
}

#[inline]
fn match_pem_marker_at(bytes: &[u8], start: usize, prefix: &[u8]) -> Option<usize> {
    // Matches `{prefix}[A-Z ]*PRIVATE KEY-----`
    if start + prefix.len() + 16 > bytes.len() || &bytes[start..start + prefix.len()] != prefix {
        return None;
    }
    let mut p = start + prefix.len();
    while p < bytes.len() && (bytes[p].is_ascii_uppercase() || bytes[p] == b' ') {
        p += 1;
    }
    if p + 5 <= bytes.len()
        && &bytes[p..p + 5] == b"-----"
        && p >= start + prefix.len() + 11
        && &bytes[p - 11..p] == b"PRIVATE KEY"
    {
        Some(p + 5)
    } else {
        None
    }
}

/// Given `k_pos` pointing at `b'K'` inside `PRIVATE KEY-----`, validates
/// `-----BEGIN [A-Z ]*PRIVATE KEY-----` and returns `(header_start, header_end)`.
#[inline]
fn match_pem_header_from_k(bytes: &[u8], k_pos: usize) -> Option<(usize, usize)> {
    if k_pos < 19
        || k_pos + 8 > bytes.len()
        || &bytes[k_pos..k_pos + 8] != b"KEY-----"
        || &bytes[k_pos - 8..k_pos] != b"PRIVATE "
    {
        return None;
    }
    let mut p = k_pos - 8;
    while p > 0 && (bytes[p - 1].is_ascii_uppercase() || bytes[p - 1] == b' ') {
        p -= 1;
    }
    if p >= 5
        && p + 6 <= k_pos - 8
        && &bytes[p - 5..p] == b"-----"
        && &bytes[p..p + 6] == b"BEGIN "
    {
        Some((p - 5, k_pos + 8))
    } else {
        None
    }
}

#[inline]
fn match_pem_block_from_header_end(bytes: &[u8], header_end: usize) -> Option<usize> {
    let mut search = header_end;
    while let Some(rel) = memchr::memmem::find(&bytes[search..], b"-----END ") {
        let end_pos = search + rel;
        if let Some(block_end) = match_pem_marker_at(bytes, end_pos, b"-----END ") {
            return Some(block_end);
        }
        search = end_pos + 9;
    }
    None
}

// ---------------------------------------------------------------------------
// Unredacted secret scanner (single AVX2 memchr3 pass over J, _, K)
// ---------------------------------------------------------------------------

const SCAN_SECRET_LABELS: &[&str] = &[
    "jwt",
    "github_token",
    "aws_access_key",
    "stripe_live_key",
    "private_key_pem",
];

/// Scans `bytes` for unredacted secrets in a single AVX2 `memchr3(J, _, K)` pass.
/// Returns `(saw_anchor, maybe_split)`: if `saw_anchor` is false, no secret can exist
/// even after stripping; if `maybe_split` is false and `bytes` contains no `0x1b` (ESC),
/// no anchor's printable ASCII neighbors can form a secret after control-char stripping.
fn scan_bytes_for_secrets(bytes: &[u8], matched: &mut [bool; 5]) -> (bool, bool) {
    // Every pattern contains one of {b'J', b'_', b'K'}:
    // - JWT (`eyJ`) -> b'J'
    // - GitHub (`gh[pousr]_`) & Stripe (`sk_live_`) -> b'_'
    // - AWS (`AKIA`) & PEM (`-----BEGIN ...PRIVATE KEY-----`) -> b'K'
    let mut saw_anchor = false;
    let mut maybe_split = false;
    for pos in memchr::memchr3_iter(b'J', b'_', b'K', bytes) {
        saw_anchor = true;
        match bytes[pos] {
            b'J' if !matched[0] => {
                if pos >= 2 && match_jwt_at(bytes, pos - 2).is_some() {
                    matched[0] = true;
                } else if !maybe_split && pos > 0 {
                    let prev = bytes[pos - 1];
                    if prev == b'y' || !is_clean_ascii_byte(prev, true) {
                        maybe_split = true;
                    }
                }
            }
            b'_' => {
                if !matched[1] && pos >= 3 && match_gh_token_at(bytes, pos - 3).is_some() {
                    matched[1] = true;
                }
                if !matched[3] && pos >= 7 && match_stripe_key_at(bytes, pos - 7, true).is_some() {
                    matched[3] = true;
                }
                if !maybe_split && (!matched[1] || !matched[3]) && pos > 0 {
                    let prev = bytes[pos - 1];
                    if !is_clean_ascii_byte(prev, true)
                        || (!matched[1] && matches!(prev, b'p' | b'o' | b'u' | b's' | b'r'))
                        || (!matched[3] && (prev == b'e' || prev == b'k'))
                    {
                        maybe_split = true;
                    }
                }
            }
            b'K' => {
                if !matched[2] && pos >= 1 && match_akia_at(bytes, pos - 1).is_some() {
                    matched[2] = true;
                }
                if !matched[4] && match_pem_header_from_k(bytes, pos).is_some() {
                    matched[4] = true;
                }
                if !maybe_split && (!matched[2] || !matched[4]) && pos > 0 && pos + 1 < bytes.len()
                {
                    let prev = bytes[pos - 1];
                    let next = bytes[pos + 1];
                    let prev_dirty = !is_clean_ascii_byte(prev, true);
                    let next_dirty = !is_clean_ascii_byte(next, true);
                    if (!matched[2] && (prev == b'A' || prev_dirty) && (next == b'I' || next_dirty))
                        || (!matched[4]
                            && (prev == b' ' || prev_dirty)
                            && (next == b'E' || next_dirty))
                    {
                        maybe_split = true;
                    }
                }
            }
            _ => {}
        }
        if matched[0] && matched[1] && matched[2] && matched[3] && matched[4] {
            break;
        }
    }
    (saw_anchor, maybe_split)
}

/// Scans arbitrary text (cassette, source, or diff) for unredacted secret patterns.
///
/// Uses a single-pass AVX2 `memchr3` prefilter + hand-written byte validators instead of
/// regexes. Hardened against G-04 control-character / ANSI escape token-join evasion by
/// scanning both the raw content and a sanitized copy with ANSI CSI/OSC sequences and
/// control characters stripped whenever any anchor could be split across control bytes.
pub fn scan_for_unredacted_secrets(content: &str) -> Vec<String> {
    let bytes = content.as_bytes();
    let mut matched = [false; 5];
    let (saw_anchor, maybe_split) = scan_bytes_for_secrets(bytes, &mut matched);
    if saw_anchor
        && !(matched[0] && matched[1] && matched[2] && matched[3] && matched[4])
        && (maybe_split || memchr::memchr(0x1b, bytes).is_some())
        && let Cow::Owned(stripped) = strip_control_chars_cow(content, true)
    {
        let _ = scan_bytes_for_secrets(stripped.as_bytes(), &mut matched);
    }
    let mut hits = Vec::new();
    for (idx, is_hit) in matched.iter().enumerate() {
        if *is_hit
            && let Some(label) = SCAN_SECRET_LABELS.get(idx)
        {
            hits.push(format!("detected unredacted {label} material"));
        }
    }
    hits
}

// ---------------------------------------------------------------------------
// Fast SIMD-vectorizable control-character & ANSI escape stripping
// ---------------------------------------------------------------------------

#[inline]
fn is_unicode_stripped_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{00AD}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}')
}

fn needs_control_strip(input: &str, strip_newlines_tabs: bool) -> bool {
    let bytes = input.as_bytes();
    let (chunks, remainder) = bytes.as_chunks::<64>();
    let mut i = 0usize;
    if strip_newlines_tabs {
        for chunk in chunks {
            let mut bad = 0u8;
            for &b in chunk {
                bad |= u8::from((b.wrapping_add(1) as i8) < 0x21);
            }
            if bad != 0 {
                for (off, &b) in chunk.iter().enumerate() {
                    if b.wrapping_sub(0x20) >= 0x5f {
                        if b < 0x80 {
                            return true;
                        }
                        return input[i + off..].chars().any(|c| {
                            matches!(c, '\n' | '\r' | '\t') || is_unicode_stripped_char(c)
                        });
                    }
                }
            }
            i += 64;
        }
    } else {
        for chunk in chunks {
            let mut bad = 0u8;
            for &b in chunk {
                let is_bad = ((b.wrapping_add(1) as i8) < 0x21) & (b != b'\n');
                bad |= u8::from(is_bad);
            }
            if bad != 0 {
                for (off, &b) in chunk.iter().enumerate() {
                    if !is_clean_ascii_byte(b, false) {
                        if b < 0x80 {
                            return true;
                        }
                        return input[i + off..].chars().any(|c| {
                            !matches!(c, '\n' | '\r' | '\t') && is_unicode_stripped_char(c)
                        });
                    }
                }
            }
            i += 64;
        }
    }

    let rem_start = bytes.len() - remainder.len();
    for (off, &b) in remainder.iter().enumerate() {
        if !is_clean_ascii_byte(b, strip_newlines_tabs) {
            if b < 0x80 {
                return true;
            }
            return input[rem_start + off..].chars().any(|c| {
                if matches!(c, '\n' | '\r' | '\t') {
                    strip_newlines_tabs
                } else {
                    is_unicode_stripped_char(c)
                }
            });
        }
    }
    false
}

/// Returns true if every byte in `bytes` is printable ASCII (`0x20..0x7f`) or `b'\n'`.
fn is_ascii_printable_or_lf(bytes: &[u8]) -> bool {
    let (chunks, remainder) = bytes.as_chunks::<16>();
    for chunk in chunks {
        let mut ok = true;
        for &b in chunk {
            ok &= (b.wrapping_sub(0x20) < 0x5f) | (b == b'\n');
        }
        if !ok {
            return false;
        }
    }
    remainder
        .iter()
        .all(|&b| b.wrapping_sub(0x20) < 0x5f || b == b'\n')
}

/// Attempts to match an ANSI OSC (`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`) or CSI
/// (`\x1b\[[0-9;]*[A-Za-z]`) escape sequence starting at `pos` where `bytes[pos] == 0x1b`.
#[inline]
fn match_ansi_escape_at(bytes: &[u8], pos: usize) -> Option<usize> {
    let next = *bytes.get(pos + 1)?;
    if next == b']' {
        let mut j = pos + 2;
        while j < bytes.len() {
            match bytes[j] {
                0x07 => return Some(j + 1),
                0x1b => {
                    if bytes.get(j + 1) == Some(&b'\\') {
                        return Some(j + 2);
                    }
                    return None;
                }
                _ => j += 1,
            }
        }
        None
    } else if next == b'[' {
        let mut j = pos + 2;
        while j < bytes.len() && (0x30..=0x3f).contains(&bytes[j]) {
            j += 1;
        }
        while j < bytes.len() && (0x20..=0x2f).contains(&bytes[j]) {
            j += 1;
        }
        if j < bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {
            Some(j + 1)
        } else {
            None
        }
    } else {
        None
    }
}

fn strip_control_chars_cow(input: &str, strip_newlines_tabs: bool) -> Cow<'_, str> {
    if !needs_control_strip(input, strip_newlines_tabs) {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();

    // Fast path for normal multi-line ASCII text when stripping newlines (e.g. secret scanning):
    // use AVX2 memchr to skip directly between `\n` bytes and copy slices in bulk.
    if strip_newlines_tabs && is_ascii_printable_or_lf(bytes) {
        let mut out = String::with_capacity(input.len());
        let mut cursor = 0usize;
        for nl in memchr::memchr_iter(b'\n', bytes) {
            out.push_str(&input[cursor..nl]);
            cursor = nl + 1;
        }
        out.push_str(&input[cursor..]);
        return Cow::Owned(out);
    }

    let mut out = String::with_capacity(input.len());
    let mut chunk_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        while i + 16 <= bytes.len() {
            let mut ok = true;
            for &b in &bytes[i..i + 16] {
                ok &= is_clean_ascii_byte(b, strip_newlines_tabs);
            }
            if !ok {
                break;
            }
            i += 16;
        }
        if i >= bytes.len() {
            break;
        }
        let b = bytes[i];
        if is_clean_ascii_byte(b, strip_newlines_tabs) {
            i += 1;
            continue;
        }
        if b < 0x80 {
            out.push_str(&input[chunk_start..i]);
            if b == 0x1b
                && let Some(end) = match_ansi_escape_at(bytes, i)
            {
                i = end;
            } else {
                i += 1;
            }
            chunk_start = i;
        } else if let Some(c) = input[i..].chars().next() {
            let clen = c.len_utf8();
            if is_unicode_stripped_char(c) {
                out.push_str(&input[chunk_start..i]);
                i += clen;
                chunk_start = i;
            } else {
                i += clen;
            }
        } else {
            break;
        }
    }
    out.push_str(&input[chunk_start..]);
    Cow::Owned(out)
}

/// Strips ANSI CSI/OSC escape sequences, ASCII & Unicode control characters
/// (excluding `\n`, `\r`, `\t`), and zero-width join-bypass characters.
pub fn strip_control_chars(input: &str) -> String {
    strip_control_chars_cow(input, false).into_owned()
}

// ---------------------------------------------------------------------------
// AVX2 memchr / memmem secret redactor
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct RedactEdit {
    start: usize,
    end: usize,
    priority: u8,
    replacement: &'static str,
}

#[inline]
fn match_url_userinfo_at_at(bytes: &[u8], at_pos: usize) -> Option<usize> {
    // Pattern: ([A-Za-z][A-Za-z0-9+.-]*://)([^/\s@?#"' ,;<>()\[\]{}\\]+)@
    // Returns start of userinfo (immediately after `://`).
    let mut p = at_pos;
    while p > 0 {
        let b = bytes[p - 1];
        if matches!(
            b,
            b'/' | b'@'
                | b'?'
                | b'#'
                | b'"'
                | b'\''
                | b','
                | b';'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'\\'
        ) || is_ascii_ws(b)
        {
            break;
        }
        p -= 1;
    }
    if p == at_pos || p < 4 || &bytes[p - 3..p] != b"://" {
        return None;
    }
    let scheme_end = p - 3;
    let mut s = scheme_end;
    while s > 0 {
        let b = bytes[s - 1];
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-') {
            s -= 1;
        } else {
            break;
        }
    }
    // Trim leading non-alpha bytes so scheme starts with [A-Za-z]
    while s < scheme_end && !bytes[s].is_ascii_alphabetic() {
        s += 1;
    }
    if s < scheme_end { Some(p) } else { None }
}

#[inline]
fn match_email_at_at(bytes: &[u8], at_pos: usize) -> Option<(usize, usize)> {
    // Pattern: \b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b
    let mut local_start = at_pos;
    while local_start > 0 && is_email_local_byte(bytes[local_start - 1]) {
        local_start -= 1;
    }
    if local_start == at_pos {
        return None;
    }
    // Enforce leading \b: since bytes[local_start - 1] is not in [A-Za-z0-9._%+-], it is not
    // an ASCII word char, so the match must begin on a word char [A-Za-z0-9_].
    while local_start < at_pos && !is_word_byte(bytes[local_start]) {
        local_start += 1;
    }
    if local_start == at_pos {
        return None;
    }

    let mut dom_end = at_pos + 1;
    while dom_end < bytes.len() && is_email_domain_byte(bytes[dom_end]) {
        dom_end += 1;
    }
    // Trim trailing non-alpha bytes (dots, hyphens, digits) to find valid TLD `[A-Za-z]{2,}\b`.
    while dom_end > at_pos + 1 && !bytes[dom_end - 1].is_ascii_alphabetic() {
        dom_end -= 1;
    }
    // Enforce trailing \b: next byte must not be a word byte.
    if dom_end < bytes.len() && is_word_byte(bytes[dom_end]) {
        return None;
    }
    let mut tld_start = dom_end;
    while tld_start > at_pos + 1 && bytes[tld_start - 1].is_ascii_alphabetic() {
        tld_start -= 1;
    }
    if dom_end - tld_start < 2 || tld_start <= at_pos + 2 || bytes[tld_start - 1] != b'.' {
        return None;
    }
    Some((local_start, dom_end))
}

#[inline]
fn match_auth_scheme_at(bytes: &[u8], start: usize, end: usize) -> Option<(usize, usize)> {
    // Pattern: (?i)\b(Bearer|Basic)\s+([^\s,;]+)
    // Returns (ws_start, val_end) so we keep `$1` and replace `[ws_start..val_end]` with " <REDACTED:AUTH>".
    if start > 0 && is_word_byte(bytes[start - 1]) {
        return None;
    }
    let mut p = end;
    while p < bytes.len() && is_ascii_ws(bytes[p]) {
        p += 1;
    }
    if p == end || p >= bytes.len() {
        return None;
    }
    let val_start = p;
    if bytes[val_start..].starts_with(b"<REDACTED") {
        return None;
    }
    let val_len = bytes[val_start..]
        .iter()
        .take_while(|&&b| is_auth_val_byte(b))
        .count();
    if val_len == 0 {
        return None;
    }
    Some((end, val_start + val_len))
}

#[inline]
fn match_prefix_before_opt_sep(bytes: &[u8], pos: usize, prefix_lower: &[u8]) -> Option<usize> {
    let plen = prefix_lower.len();
    // Try with separator `_` or `-`
    if pos > plen
        && (bytes[pos - 1] == b'_' || bytes[pos - 1] == b'-')
        && bytes[pos - 1 - plen..pos - 1].eq_ignore_ascii_case(prefix_lower)
    {
        return Some(pos - 1 - plen);
    }
    // Try without separator
    if pos >= plen && bytes[pos - plen..pos].eq_ignore_ascii_case(prefix_lower) {
        return Some(pos - plen);
    }
    None
}

#[inline]
fn is_kv_prefix_boundary(bytes: &[u8], key_start: usize) -> bool {
    if key_start == 0 {
        return true;
    }
    let prev = bytes[key_start - 1];
    if !is_b64url_byte(prev) {
        return true;
    }
    key_start >= 2 && prev == b'-' && bytes[key_start - 2] == b'-'
}

#[inline]
fn match_kv_value_after_key(bytes: &[u8], key_start: usize, key_end: usize) -> Option<(usize, usize)> {
    if !is_kv_prefix_boundary(bytes, key_start) {
        return None;
    }
    let mut p = key_end;
    // Allow matching closing quote around JSON/dict keys, e.g. `"password": "hunter2"`.
    if key_start > 0
        && matches!(bytes[key_start - 1], b'"' | b'\'')
        && p < bytes.len()
        && bytes[p] == bytes[key_start - 1]
    {
        p += 1;
    }
    while p < bytes.len() && is_ascii_ws(bytes[p]) {
        p += 1;
    }
    if p >= bytes.len() || (bytes[p] != b'=' && bytes[p] != b':') {
        return None;
    }
    p += 1;
    while p < bytes.len() && is_ascii_ws(bytes[p]) {
        p += 1;
    }
    if p >= bytes.len() {
        return None;
    }
    let val_start = if bytes[p] == b'"' || bytes[p] == b'\'' {
        let quote = bytes[p];
        p += 1;
        let start = p;
        while p < bytes.len() && bytes[p] != quote && bytes[p] != b'\n' && bytes[p] != b'\r' {
            if bytes[p] == b'\\' && p + 1 < bytes.len() {
                p += 2;
            } else {
                p += 1;
            }
        }
        start
    } else {
        let start = p;
        while p < bytes.len()
            && !is_ascii_ws(bytes[p])
            && !matches!(bytes[p], b'"' | b'\'' | b'&' | b',' | b';')
        {
            p += 1;
        }
        start
    };
    if p == val_start || bytes[val_start..p].starts_with(b"<REDACTED") {
        return None;
    }
    Some((val_start, p))
}

#[inline]
fn try_push_kv_at_k(bytes: &[u8], pos: usize, edits: &mut Vec<RedactEdit>) {
    if pos + 2 >= bytes.len() || (bytes[pos + 1] | 0x20) != b'e' {
        return;
    }
    match bytes[pos + 2] | 0x20 {
        b'y' => {
            // `api[_-]?key` or `private[_-]?key`
            if let Some(ks) = match_prefix_before_opt_sep(bytes, pos, b"api")
                .or_else(|| match_prefix_before_opt_sep(bytes, pos, b"private"))
                && let Some((vs, ve)) = match_kv_value_after_key(bytes, ks, pos + 3)
            {
                edits.push(RedactEdit {
                    start: vs,
                    end: ve,
                    priority: 6,
                    replacement: "<REDACTED:SECRET>",
                });
            }
        }
        b'n' => {
            // `(access|refresh|id)?[_-]?token`
            if pos >= 2
                && (bytes[pos - 2] | 0x20) == b't'
                && (bytes[pos - 1] | 0x20) == b'o'
            {
                let base = pos - 2;
                let candidate = match_prefix_before_opt_sep(bytes, base, b"access")
                    .or_else(|| match_prefix_before_opt_sep(bytes, base, b"refresh"))
                    .or_else(|| match_prefix_before_opt_sep(bytes, base, b"id"));
                let ks = match candidate {
                    Some(k) if is_kv_prefix_boundary(bytes, k) => k,
                    _ => base,
                };
                if let Some((vs, ve)) = match_kv_value_after_key(bytes, ks, pos + 3) {
                    edits.push(RedactEdit {
                        start: vs,
                        end: ve,
                        priority: 6,
                        replacement: "<REDACTED:SECRET>",
                    });
                }
            }
        }
        _ => {}
    }
}

/// 12-literal, 2-byte case-insensitive AVX2 SlimTeddy prefilter covering:
/// `passw(ord|d)` (`sw`), `(client[_-]?)?secret` (`cr`), and `authorization` (`iz`).
fn kv_anchor_regex() -> Option<&'static regex::bytes::Regex> {
    static RE: std::sync::OnceLock<Option<regex::bytes::Regex>> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::bytes::Regex::new(r"(?-u)(?i:sw|cr|iz)").ok())
        .as_ref()
}

#[inline]
fn try_push_auth_at_b(bytes: &[u8], pos: usize, edits: &mut Vec<RedactEdit>) {
    if pos + 5 >= bytes.len() {
        return;
    }
    let end = match bytes[pos + 1] | 0x20 {
        b'e' if pos + 6 < bytes.len()
            && (bytes[pos + 2] | 0x20) == b'a'
            && (bytes[pos + 3] | 0x20) == b'r'
            && (bytes[pos + 4] | 0x20) == b'e'
            && (bytes[pos + 5] | 0x20) == b'r' =>
        {
            pos + 6
        }
        b'a' if (bytes[pos + 2] | 0x20) == b's'
            && (bytes[pos + 3] | 0x20) == b'i'
            && (bytes[pos + 4] | 0x20) == b'c' =>
        {
            pos + 5
        }
        _ => return,
    };
    if let Some((ws_start, val_end)) = match_auth_scheme_at(bytes, pos, end) {
        edits.push(RedactEdit {
            start: ws_start,
            end: val_end,
            priority: 5,
            replacement: " <REDACTED:AUTH>",
        });
    }
}

fn collect_redact_edits_fused(
    input: &str,
    include_emails: bool,
    home_trimmed: Option<&str>,
) -> Vec<RedactEdit> {
    let bytes = input.as_bytes();
    let mut edits = Vec::new();

    // 1. AVX2 memchr3 scan for J (JWT), _ (GitHub/Stripe tokens), K (AWS AKIA / PEM / uppercase KEY/TOKEN).
    let mut skip_jwt_until = 0usize;
    for pos in memchr::memchr3_iter(b'J', b'_', b'K', bytes) {
        match bytes[pos] {
            b'J' if pos >= 2 && pos >= skip_jwt_until => {
                if let Some(jwt_end) = match_jwt_at(bytes, pos - 2) {
                    edits.push(RedactEdit {
                        start: pos - 2,
                        end: jwt_end,
                        priority: 3,
                        replacement: "<REDACTED:JWT>",
                    });
                    if bytes.get(jwt_end) != Some(&b'.') {
                        skip_jwt_until = jwt_end;
                    }
                }
            }
            b'_' => {
                if pos >= 3
                    && let Some(tok_end) = match_gh_token_at(bytes, pos - 3)
                {
                    edits.push(RedactEdit {
                        start: pos - 3,
                        end: tok_end,
                        priority: 4,
                        replacement: "<REDACTED:TOKEN>",
                    });
                } else if pos >= 10
                    && let Some(tok_end) = match_github_pat_at(bytes, pos - 10)
                {
                    edits.push(RedactEdit {
                        start: pos - 10,
                        end: tok_end,
                        priority: 4,
                        replacement: "<REDACTED:TOKEN>",
                    });
                } else if pos >= 7
                    && let Some(tok_end) = match_stripe_key_at(bytes, pos - 7, false)
                {
                    edits.push(RedactEdit {
                        start: pos - 7,
                        end: tok_end,
                        priority: 4,
                        replacement: "<REDACTED:TOKEN>",
                    });
                }
            }
            b'K' => {
                if pos >= 1
                    && let Some(tok_end) = match_akia_at(bytes, pos - 1)
                {
                    edits.push(RedactEdit {
                        start: pos - 1,
                        end: tok_end,
                        priority: 4,
                        replacement: "<REDACTED:TOKEN>",
                    });
                } else if let Some((hdr_start, hdr_end)) = match_pem_header_from_k(bytes, pos) {
                    if let Some(block_end) = match_pem_block_from_header_end(bytes, hdr_end) {
                        edits.push(RedactEdit {
                            start: hdr_start,
                            end: block_end,
                            priority: 1,
                            replacement: "<REDACTED:PRIVATE_KEY>",
                        });
                    } else {
                        edits.push(RedactEdit {
                            start: hdr_start,
                            end: hdr_end,
                            priority: 2,
                            replacement: "<REDACTED:PRIVATE_KEY>",
                        });
                    }
                } else {
                    try_push_kv_at_k(bytes, pos, &mut edits);
                }
            }
            _ => {}
        }
    }

    // 2. AVX2 memchr3 scan for `k` (`sk-`, lowercase `key`/`token`), `x` (`xox`), and `@` (URL userinfo + email).
    for pos in memchr::memchr3_iter(b'k', b'x', b'@', bytes) {
        match bytes[pos] {
            b'k' => {
                if pos >= 1
                    && bytes[pos - 1] == b's'
                    && bytes.get(pos + 1) == Some(&b'-')
                    && let Some(tok_end) = match_sk_dash_at(bytes, pos - 1)
                {
                    edits.push(RedactEdit {
                        start: pos - 1,
                        end: tok_end,
                        priority: 4,
                        replacement: "<REDACTED:TOKEN>",
                    });
                } else {
                    try_push_kv_at_k(bytes, pos, &mut edits);
                }
            }
            b'x' => {
                if pos + 4 < bytes.len()
                    && bytes[pos + 1] == b'o'
                    && bytes[pos + 2] == b'x'
                    && let Some(tok_end) = match_slack_token_at(bytes, pos)
                {
                    edits.push(RedactEdit {
                        start: pos,
                        end: tok_end,
                        priority: 4,
                        replacement: "<REDACTED:TOKEN>",
                    });
                }
            }
            b'@' => {
                if let Some(userinfo_start) = match_url_userinfo_at_at(bytes, pos) {
                    edits.push(RedactEdit {
                        start: userinfo_start,
                        end: pos + 1,
                        priority: 0,
                        replacement: "",
                    });
                }
                if include_emails
                    && let Some((es, ee)) = match_email_at_at(bytes, pos)
                {
                    edits.push(RedactEdit {
                        start: es,
                        end: ee,
                        priority: 7,
                        replacement: "<REDACTED:EMAIL>",
                    });
                }
            }
            _ => {}
        }
    }

    // 3. AVX2 memchr2 scan for `b`/`B` (`Bearer`/`Basic`).
    for pos in memchr::memchr2_iter(b'b', b'B', bytes) {
        try_push_auth_at_b(bytes, pos, &mut edits);
    }

    // 4. Single AVX2 2-byte SlimTeddy pass for `passw(ord|d)` (`sw`), `secret` (`cr`), `authorization` (`iz`).
    if let Some(re) = kv_anchor_regex() {
        for m in re.find_iter(bytes) {
            let pos = m.start();
            match bytes[pos] | 0x20 {
                b's' => {
                    // `sw` -> `password` or `passwd`
                    if pos >= 3 && bytes[pos - 3..pos].eq_ignore_ascii_case(b"pas") {
                        if pos + 5 <= bytes.len()
                            && bytes[pos + 2..pos + 5].eq_ignore_ascii_case(b"ord")
                        {
                            if let Some((vs, ve)) =
                                match_kv_value_after_key(bytes, pos - 3, pos + 5)
                            {
                                edits.push(RedactEdit {
                                    start: vs,
                                    end: ve,
                                    priority: 6,
                                    replacement: "<REDACTED:SECRET>",
                                });
                            }
                        } else if pos + 3 <= bytes.len()
                            && (bytes[pos + 2] | 0x20) == b'd'
                            && let Some((vs, ve)) =
                                match_kv_value_after_key(bytes, pos - 3, pos + 3)
                        {
                            edits.push(RedactEdit {
                                start: vs,
                                end: ve,
                                priority: 6,
                                replacement: "<REDACTED:SECRET>",
                            });
                        }
                    }
                }
                b'c' => {
                    // `cr` -> `(client[_-]?)?secret`
                    if pos >= 2
                        && pos + 4 <= bytes.len()
                        && bytes[pos - 2..pos].eq_ignore_ascii_case(b"se")
                        && bytes[pos + 2..pos + 4].eq_ignore_ascii_case(b"et")
                    {
                        let base = pos - 2;
                        let candidate = match_prefix_before_opt_sep(bytes, base, b"client");
                        let ks = match candidate {
                            Some(k) if is_kv_prefix_boundary(bytes, k) => k,
                            _ => base,
                        };
                        if let Some((vs, ve)) = match_kv_value_after_key(bytes, ks, pos + 4) {
                            edits.push(RedactEdit {
                                start: vs,
                                end: ve,
                                priority: 6,
                                replacement: "<REDACTED:SECRET>",
                            });
                        }
                    }
                }
                b'i' => {
                    // `iz` -> `authorization`
                    if pos >= 6
                        && pos + 7 <= bytes.len()
                        && bytes[pos - 6..pos].eq_ignore_ascii_case(b"author")
                        && bytes[pos + 2..pos + 7].eq_ignore_ascii_case(b"ation")
                        && let Some((vs, ve)) =
                            match_kv_value_after_key(bytes, pos - 6, pos + 7)
                    {
                        edits.push(RedactEdit {
                            start: vs,
                            end: ve,
                            priority: 6,
                            replacement: "<REDACTED:SECRET>",
                        });
                    }
                }
                _ => {}
            }
        }
    }

    // 5. Optional home-directory prefix shortening fused into the same edit pass.
    if let Some(trimmed) = home_trimmed {
        collect_home_edits(input, trimmed, &mut edits);
    }

    edits
}

/// Applies non-overlapping edits in priority order and returns `(output, needs_recheck)`.
/// `needs_recheck` is false when no deletion (priority 0) or partial non-whitespace overlap
/// occurred, proving the output is already at fixed point without a redundant second scan.
fn apply_redact_edits(input: &str, mut edits: Vec<RedactEdit>) -> (String, bool) {
    let bytes = input.as_bytes();
    let mut needs_recheck = false;
    let already_disjoint = edits.windows(2).all(|w| w[0].end <= w[1].start);
    let selected: Vec<RedactEdit> = if already_disjoint {
        for e in &edits {
            if e.priority == 0 {
                needs_recheck = true;
            }
        }
        edits
    } else {
        edits.sort_unstable_by_key(|e| (e.priority, e.start));
        let mut accepted: Vec<RedactEdit> = Vec::with_capacity(edits.len());
        for edit in edits {
            let idx = accepted.partition_point(|a| a.end <= edit.start);
            let overlap = accepted.get(idx).filter(|a| a.start < edit.end);
            if let Some(&winner) = overlap {
                let has_leading = edit.start < winner.start
                    && bytes[edit.start..winner.start]
                        .iter()
                        .any(|&b| !is_ascii_ws(b));
                let has_trailing = edit.end > winner.end
                    && bytes[winner.end..edit.end]
                        .iter()
                        .any(|&b| !is_ascii_ws(b));
                if has_leading || has_trailing {
                    needs_recheck = true;
                }
                if (edit.priority == 5 || edit.priority == 6)
                    && edit.start <= winner.start
                    && has_trailing
                {
                    // Any unredacted suffix after the overlapping winner(s) inside a KV/Auth
                    // value would be skipped on recheck once the value begins with `<REDACTED:`,
                    // so strip uncovered trailing segments up to `edit.end`.
                    let mut scan_pos = winner.end;
                    let mut next_idx = idx + 1;
                    while scan_pos < edit.end {
                        let gap_end = match accepted.get(next_idx) {
                            Some(next) if next.start < edit.end => next.start,
                            _ => edit.end,
                        };
                        if gap_end > scan_pos
                            && bytes[scan_pos..gap_end].iter().any(|&b| !is_ascii_ws(b))
                        {
                            accepted.insert(
                                next_idx,
                                RedactEdit {
                                    start: scan_pos,
                                    end: gap_end,
                                    priority: edit.priority,
                                    replacement: "",
                                },
                            );
                            next_idx += 1;
                        }
                        if let Some(next) = accepted.get(next_idx)
                            && next.start < edit.end
                        {
                            scan_pos = next.end;
                            next_idx += 1;
                        } else {
                            break;
                        }
                    }
                }
            } else {
                if edit.priority == 0 {
                    needs_recheck = true;
                }
                accepted.insert(idx, edit);
            }
        }
        accepted
    };

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    for edit in selected {
        if edit.start >= cursor && edit.end <= input.len() {
            out.push_str(&input[cursor..edit.start]);
            out.push_str(edit.replacement);
            cursor = edit.end;
        }
    }
    out.push_str(&input[cursor..]);
    (out, needs_recheck)
}

fn collect_home_edits(input: &str, trimmed: &str, edits: &mut Vec<RedactEdit>) {
    let haystack = input.as_bytes();
    let needle = trimmed.as_bytes();
    let finder = memchr::memmem::Finder::new(needle);
    let mut search = 0usize;
    while let Some(rel) = finder.find(&haystack[search..]) {
        let pos = search + rel;
        let after_idx = pos + needle.len();
        let next_byte = haystack.get(after_idx).copied();
        if next_byte == Some(b'/') || next_byte == Some(b'\\') {
            edits.push(RedactEdit {
                start: pos,
                end: after_idx + 1,
                priority: 8,
                replacement: "~/",
            });
            search = after_idx + 1;
        } else {
            let is_boundary = match input[after_idx..].chars().next() {
                None => true,
                Some(c) => !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')),
            };
            if is_boundary {
                edits.push(RedactEdit {
                    start: pos,
                    end: after_idx,
                    priority: 8,
                    replacement: "~",
                });
            }
            search = after_idx;
        }
    }
}

fn redact_once_cow<'a>(
    input: &'a str,
    include_emails: bool,
    already_stripped: bool,
    home_trimmed: Option<&str>,
) -> (Cow<'a, str>, bool) {
    let s = if already_stripped {
        Cow::Borrowed(input)
    } else {
        strip_control_chars_cow(input, false)
    };
    let edits = collect_redact_edits_fused(s.as_ref(), include_emails, home_trimmed);
    if edits.is_empty() {
        return (s, false);
    }
    let (out, needs_recheck) = apply_redact_edits(s.as_ref(), edits);
    (Cow::Owned(out), needs_recheck)
}

/// Sanitizes control characters and redacts secrets, URL userinfo, and email addresses
/// to a fixed point so control-character join-bypass payloads (e.g. `tok\x1fen=secret`
/// or `alice@\x12example.com`) can never bypass redaction and rejoin on display.
///
/// Guaranteed idempotent: `redact(&redact(x)) == redact(x)`.
pub fn redact(input: &str) -> String {
    let (first, mut needs_recheck) = redact_once_cow(input, true, false, None);
    let mut current = match first {
        Cow::Borrowed(s) => return s.to_string(),
        Cow::Owned(next) => next,
    };
    if !needs_recheck {
        return current;
    }
    for _ in 0..7 {
        let (res, recheck) = redact_once_cow(&current, true, true, None);
        needs_recheck = recheck;
        match res {
            Cow::Borrowed(_) => break,
            Cow::Owned(next) => {
                if next == current {
                    break;
                }
                current = next;
                if !needs_recheck {
                    break;
                }
            }
        }
    }
    current
}

#[inline]
fn is_sensitive_argv_flag(flag: &str) -> bool {
    match flag.len() {
        5 => flag.eq_ignore_ascii_case("--key"),
        6 => flag.eq_ignore_ascii_case("--auth"),
        7 => flag.eq_ignore_ascii_case("--token"),
        8 => {
            flag.eq_ignore_ascii_case("--secret")
                || flag.eq_ignore_ascii_case("--passwd")
                || flag.eq_ignore_ascii_case("--apikey")
                || flag.eq_ignore_ascii_case("--bearer")
        }
        9 => flag.eq_ignore_ascii_case("--api-key"),
        10 => flag.eq_ignore_ascii_case("--password") || flag.eq_ignore_ascii_case("--id-token"),
        13 => flag.eq_ignore_ascii_case("--private-key"),
        14 => flag.eq_ignore_ascii_case("--access-token"),
        15 => {
            flag.eq_ignore_ascii_case("--authorization")
                || flag.eq_ignore_ascii_case("--refresh-token")
                || flag.eq_ignore_ascii_case("--client-secret")
        }
        _ => false,
    }
}

fn redact_argv_token(raw: &str) -> String {
    let (first, mut needs_recheck) = redact_once_cow(raw, false, true, None);
    let mut current = match first {
        Cow::Borrowed(s) => return s.to_string(),
        Cow::Owned(next) => next,
    };
    if !needs_recheck {
        return current;
    }
    for _ in 0..7 {
        let (res, recheck) = redact_once_cow(&current, false, true, None);
        needs_recheck = recheck;
        match res {
            Cow::Borrowed(_) => break,
            Cow::Owned(next) => {
                if next == current {
                    break;
                }
                current = next;
                if !needs_recheck {
                    break;
                }
            }
        }
    }
    current
}

/// Redacts secret values in command-line arguments:
/// - Values following `--api-key`, `--key`, `--token`, `--secret`, `--password`,
///   `--authorization` (and `=` forms)
/// - Issued token prefixes (`ghp_`, `AKIA`, `sk_live_`, JWTs, etc.)
/// - URL userinfo (`https://user:pass@host/path` -> `https://host/path`)
///
/// Preserves non-secret flags such as `--max-tokens` and `--token-budget`.
pub fn redact_argv(argv: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(argv.len());
    let mut redact_next = false;

    for arg in argv {
        let clean = strip_control_chars(arg);
        if redact_next {
            out.push(if clean.starts_with("<REDACTED") {
                clean
            } else {
                "<REDACTED>".to_string()
            });
            redact_next = false;
            continue;
        }

        if let Some((flag, val)) = clean.split_once('=') {
            if is_sensitive_argv_flag(flag) {
                let replacement = if val.starts_with("<REDACTED") {
                    val.to_string()
                } else {
                    "<REDACTED>".to_string()
                };
                out.push(format!("{flag}={replacement}"));
            } else {
                out.push(format!("{flag}={}", redact_argv_token(val)));
            }
            continue;
        }

        if is_sensitive_argv_flag(&clean) {
            out.push(clean);
            redact_next = true;
            continue;
        }

        out.push(redact_argv_token(&clean));
    }

    out
}

/// Scrubs privacy-sensitive text by stripping control characters, shortening `$HOME`
/// prefixes to `~/`, and redacting email addresses (`user@host`) and secrets to fixed point.
pub fn scrub_privacy_text(input: &str, home_dir: Option<&str>) -> String {
    let home_trimmed = home_dir
        .map(|h| h.trim_end_matches(['/', '\\']))
        .filter(|h| !h.is_empty());
    let home_has_tilde = home_trimmed.is_some_and(|h| h.as_bytes().contains(&b'~'));

    let (first, mut needs_recheck) = redact_once_cow(input, true, false, home_trimmed);
    let mut current = match first {
        Cow::Borrowed(s) => return s.to_string(),
        Cow::Owned(next) => next,
    };
    if !needs_recheck && !home_has_tilde {
        return current;
    }

    for _ in 0..7 {
        let (res, recheck) = redact_once_cow(&current, true, true, home_trimmed);
        needs_recheck = recheck;
        match res {
            Cow::Borrowed(_) => break,
            Cow::Owned(next) => {
                if next == current {
                    break;
                }
                current = next;
                if !needs_recheck && !home_has_tilde {
                    break;
                }
            }
        }
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::har::{HarImportOptions, parse_har_1_2};

    #[test]
    fn redactor_scrubs_bearer_and_preserves_determinism() {
        let har = include_str!("../../../fixtures/sample-todo.har");
        let mut exchanges = parse_har_1_2("sample-todo.har", har, &HarImportOptions::default()).unwrap();
        let mut redactor = Redactor::new();
        for ex in &mut exchanges {
            redactor.scrub_exchange(ex);
        }
        let h0 = exchanges[0].request.header_ci("authorization").unwrap();
        let h1 = exchanges[1].request.header_ci("authorization").unwrap();
        assert_eq!(h0, "Bearer <REDACTED:BEARER:1>");
        assert_eq!(h0, h1, "same secret must map to same placeholder across exchanges");
        let json = serde_json::to_string(&exchanges).unwrap();
        assert!(scan_for_unredacted_secrets(&json).is_empty());
    }

    #[test]
    fn scanner_catches_control_char_and_ansi_token_join_evasion() {
        let split_jwt = [
            "eyJhbGciOi",
            "\x07",
            "JIUzI1NiJ9.eyJzdWI",
            "\x00",
            "iOiIxMjM0NTY3ODkwIn0.sig12345",
        ]
        .concat();
        let jwt_hits = scan_for_unredacted_secrets(&split_jwt);
        assert!(jwt_hits.iter().any(|h| h.contains("jwt")));

        let ansi_aws = ["AKIA", "\x1b[31m", "IOSFODNN7", "\x1b[0m", "EXAMPLE"].concat();
        let aws_hits = scan_for_unredacted_secrets(&ansi_aws);
        assert!(aws_hits.iter().any(|h| h.contains("aws_access_key")));

        let bell_stripe = ["sk_live_", "\x07", "abcdef1234567890", "\x7f", "xyz"].concat();
        let stripe_hits = scan_for_unredacted_secrets(&bell_stripe);
        assert!(stripe_hits.iter().any(|h| h.contains("stripe_live_key")));
    }

    #[test]
    fn redact_is_idempotent() {
        let synthetic_gh = ["ghp_", "0123456789abcdef0123456789"].concat();
        let synthetic_aws = ["AKIA", "0123456789ABCDEF"].concat();
        let samples = [
            "plain safe log line\n\tindented".to_string(),
            "tok\x1fen=supersecret".to_string(),
            "contact alice@\x12example.com for help".to_string(),
            "https://alice:s3cr3t@api.example.com/v1/items".to_string(),
            format!("Authorization: Bearer {synthetic_gh} and aws={synthetic_aws}"),
            "api_key=my_secret_123 password=hunter2".to_string(),
        ];
        for sample in &samples {
            let once = redact(sample);
            let twice = redact(&once);
            assert_eq!(once, twice, "redact must be idempotent for input: {sample:?}");
        }
    }

    #[test]
    fn redact_blocks_control_char_join_bypass() {
        let split_token = "tok\x1fen=secret";
        let scrubbed_token = redact(split_token);
        assert!(!scrubbed_token.contains("secret"), "got: {scrubbed_token}");
        assert!(scrubbed_token.contains("<REDACTED:SECRET>"), "got: {scrubbed_token}");
        assert_eq!(redact(&scrubbed_token), scrubbed_token);

        let split_email = "alice@\x12example.com";
        let scrubbed_email = redact(split_email);
        assert!(!scrubbed_email.contains("alice"), "got: {scrubbed_email}");
        assert!(!scrubbed_email.contains("example.com"), "got: {scrubbed_email}");
        assert_eq!(scrubbed_email, "<REDACTED:EMAIL>");
        assert_eq!(redact(&scrubbed_email), scrubbed_email);

        let zwsp_secret = "pass\u{200B}word=my_hidden_pass";
        let scrubbed_zwsp = redact(zwsp_secret);
        assert!(!scrubbed_zwsp.contains("my_hidden_pass"), "got: {scrubbed_zwsp}");
        assert_eq!(redact(&scrubbed_zwsp), scrubbed_zwsp);
    }

    #[test]
    fn redact_argv_redacts_secrets_and_userinfo_preserves_safe_flags() {
        let synthetic_gh = ["ghp_", "0123456789abcdef0123456789"].concat();
        let argv: Vec<String> = vec![
            "cli-anything".to_string(),
            "--token".to_string(),
            "super-secret-token".to_string(),
            "--api-key=secret-key-val".to_string(),
            "--max-tokens".to_string(),
            "200".to_string(),
            "--token-budget".to_string(),
            "500".to_string(),
            "https://user:pass@api.example.com/v1/items".to_string(),
            synthetic_gh,
        ];
        let redacted = redact_argv(&argv);
        assert_eq!(
            redacted,
            vec![
                "cli-anything",
                "--token",
                "<REDACTED>",
                "--api-key=<REDACTED>",
                "--max-tokens",
                "200",
                "--token-budget",
                "500",
                "https://api.example.com/v1/items",
                "<REDACTED:TOKEN>",
            ]
        );
        // Idempotent across second pass
        assert_eq!(redact_argv(&redacted), redacted);
    }

    #[test]
    fn scrub_privacy_text_shortens_home_and_masks_emails() {
        let home = "/home/alice";
        let input = "Opened /home/alice/projects/app.rs (home=/home/alice) by alice@\x12example.com";
        let scrubbed = scrub_privacy_text(input, Some(home));
        assert!(!scrubbed.contains("/home/alice"), "got: {scrubbed}");
        assert!(scrubbed.contains("~/projects/app.rs"), "got: {scrubbed}");
        assert!(scrubbed.contains("(home=~)"), "got: {scrubbed}");
        assert!(!scrubbed.contains("example.com"), "got: {scrubbed}");
        assert!(scrubbed.contains("<REDACTED:EMAIL>"), "got: {scrubbed}");
        assert_eq!(scrub_privacy_text(&scrubbed, Some(home)), scrubbed);
    }

    #[test]
    fn redact_preserves_rule_precedence_and_edge_cases() {
        let jwt = [
            "eyJ",
            "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkJlbmNoIn0.",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ]
        .concat();
        assert_eq!(
            redact(&format!("Authorization: Bearer {jwt}")),
            "Authorization: <REDACTED:SECRET> <REDACTED:JWT>"
        );
        assert_eq!(
            redact("Authorization: Bearer my_secret_token"),
            "Authorization: <REDACTED:SECRET> <REDACTED:AUTH>"
        );
        assert_eq!(
            redact("https://alice:s3cr3t@api.example.com/v1/items"),
            "https://api.example.com/v1/items"
        );
        assert_eq!(
            redact("https://password=secret@example.com/api"),
            "https://example.com/api"
        );
        assert_eq!(
            redact("https://user:token=abc@api.example.com/v1"),
            "https://api.example.com/v1"
        );
        assert_eq!(
            redact("api_key=alice@example.com"),
            "api_key=<REDACTED:SECRET>"
        );
        let pem = [
            "-----BEGIN ",
            "RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END ",
            "RSA PRIVATE KEY-----",
        ]
        .concat();
        assert_eq!(redact(&pem), "<REDACTED:PRIVATE_KEY>");
        let pem_hdr = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        assert_eq!(redact(&pem_hdr), "<REDACTED:PRIVATE_KEY>");

        // G-04 newline-split evasion must still be caught by scan_for_unredacted_secrets
        let nl_aws = ["AK\n", "IAIOSFODNN7EXAMPLE"].concat();
        assert!(scan_for_unredacted_secrets(&nl_aws).iter().any(|h| h.contains("aws_access_key")));
        let nl_jwt = ["ey\n", "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig"].concat();
        assert!(scan_for_unredacted_secrets(&nl_jwt).iter().any(|h| h.contains("jwt")));
        let nl_pem = ["-----BEGIN ", "PRIVATE \n", "KEY-----"].concat();
        assert!(scan_for_unredacted_secrets(&nl_pem).iter().any(|h| h.contains("private_key_pem")));
    }

    #[test]
    fn redact_regressions_userinfo_overlap_csi_quoted_kv() {
        // 2. URL userinfo backward scan stops on RFC 3986 delimiters (does not corrupt JSON).
        let json_line = r#"{"url":"https://example.com","email":"user@example.com"}"#;
        let out = redact(json_line);
        assert_eq!(
            out,
            r#"{"url":"https://example.com","email":"<REDACTED:EMAIL>"}"#
        );

        // 3. Overlapping edit leaks: trailing suffix and leading prefix on priority 5/6 edits.
        let aws = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
        let kv_tail = format!("token={aws}_trailing_secret");
        let kv_tail_redacted = redact(&kv_tail);
        assert!(
            !kv_tail_redacted.contains("trailing_secret"),
            "leaked trailing suffix: {kv_tail_redacted}"
        );
        assert_eq!(redact(&kv_tail_redacted), kv_tail_redacted);

        let kv_both = format!("token=prefix_{aws}_trailing_secret");
        let kv_both_redacted = redact(&kv_both);
        assert!(
            !kv_both_redacted.contains("prefix_") && !kv_both_redacted.contains("trailing_secret"),
            "leaked prefix or suffix: {kv_both_redacted}"
        );
        assert_eq!(redact(&kv_both_redacted), kv_both_redacted);

        let auth_tail = format!("Bearer {aws}_tail_secret");
        let auth_tail_redacted = redact(&auth_tail);
        assert!(
            !auth_tail_redacted.contains("tail_secret"),
            "leaked bearer suffix: {auth_tail_redacted}"
        );
        assert_eq!(redact(&auth_tail_redacted), auth_tail_redacted);

        // 4. Full ECMA-48 CSI sequences (private params `?`, intermediate bytes, non-alpha final `~`).
        let csi = "hi\x1b[?25l\x1b[1~\x1b[2 qthere";
        assert_eq!(strip_control_chars(csi), "hithere");
        let split_aws = format!("AK\x1b[?25l{}", "IAIOSFODNN7EXAMPLE");
        assert_eq!(redact(&split_aws), "<REDACTED:TOKEN>");

        // 7. Quoted KV values and JSON-quoted keys.
        assert_eq!(redact(r#"password="hunter2""#), r#"password="<REDACTED:SECRET>""#);
        assert_eq!(redact("api_key='s3cr3t_val'"), "api_key='<REDACTED:SECRET>'");
        let json_kv = r#"{"password": "hunter2", "ok": true}"#;
        let json_kv_redacted = redact(json_kv);
        assert_eq!(json_kv_redacted, r#"{"password": "<REDACTED:SECRET>", "ok": true}"#);
        assert_eq!(redact(&json_kv_redacted), json_kv_redacted);
    }

    #[test]
    fn redactor_scrubs_nested_json_url_userinfo_and_trimmed_headers() {
        use cli_anything_ir::{ContentEncoding, TransportProtocol, WireRequest, WireResponse};
        let mut ex = WireExchange {
            id: "ex_reg".to_string(),
            evidence_id: None,
            captured_at: None,
            request: WireRequest {
                method: "POST".to_string(),
                url: "https://alice:hunter2@api.example.com/v1/login".to_string(),
                protocol: TransportProtocol::Http11,
                headers: vec![
                    OrderedHeader::new("Authorization", "Bearer   <REDACTED:BEARER:1>"),
                    OrderedHeader::new("Cookie", "  <REDACTED:COOKIE:1>"),
                ],
                content_encoding: ContentEncoding::Identity,
                body: WireBody::Json {
                    value: serde_json::json!({
                        "auth": {
                            "access_token": "nested_tok_123",
                            "items": [{"password": "nested_pw_456"}]
                        }
                    }),
                    raw: None,
                },
            },
            response: WireResponse {
                status: 200,
                protocol: TransportProtocol::Http11,
                headers: vec![],
                content_encoding: ContentEncoding::Identity,
                body: WireBody::Empty,
                stream_frames: vec![],
            },
            redactions: vec![],
            volatile_pointers: vec![],
        };

        let mut redactor = Redactor::new();
        redactor.scrub_exchange(&mut ex);

        // 6. URL userinfo stripped & recorded even without `?`.
        assert_eq!(ex.request.url, "https://api.example.com/v1/login");
        assert!(
            ex.redactions
                .iter()
                .any(|r| r.location == "request.url.userinfo" && r.category == "url_userinfo")
        );

        // 8. Pre-redacted headers with leading spaces are not double-redacted.
        assert_eq!(ex.request.headers[0].value, "Bearer   <REDACTED:BEARER:1>");
        assert_eq!(ex.request.headers[1].value, "  <REDACTED:COOKIE:1>");
        assert!(!ex.redactions.iter().any(|r| r.location.starts_with("request.headers.")));

        // 5. Nested Object/Array under sensitive key `auth` was recursed into.
        if let WireBody::Json { value, .. } = &ex.request.body {
            let tok = value["auth"]["access_token"].as_str().unwrap();
            let pw = value["auth"]["items"][0]["password"].as_str().unwrap();
            assert!(tok.starts_with("<REDACTED:SECRET:"), "got {tok}");
            assert!(pw.starts_with("<REDACTED:SECRET:"), "got {pw}");
        } else {
            panic!("expected JSON body");
        }
    }

    #[test]
    fn redact_and_scrub_cover_mixed_case_and_fused_home() {
        let slack = ["xox", "b-1234567890-abcdef"].concat();
        let openai = ["sk-", "0123456789abcdef0123456789"].concat();
        let input = format!(
            "PaSsWoRd=s1 PaSsWd=s2 ClIeNt_SeCrEt=s3 AuThOrIzAtIoN: tok4 BeArEr tok5 BaSiC tok6 {slack} {openai} /home/bob/app.rs"
        );
        let scrubbed = scrub_privacy_text(&input, Some("/home/bob"));
        for leaked in ["s1", "s2", "s3", "tok4", "tok5", "tok6", "1234567890", "0123456789abcdef", "/home/bob"] {
            assert!(!scrubbed.contains(leaked), "leaked {leaked} in: {scrubbed}");
        }
        assert!(scrubbed.contains("~/app.rs"), "expected shortened home in: {scrubbed}");
        assert_eq!(scrub_privacy_text(&scrubbed, Some("/home/bob")), scrubbed);
    }
}
