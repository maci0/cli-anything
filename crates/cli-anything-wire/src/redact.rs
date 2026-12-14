use cli_anything_ir::{OrderedHeader, RedactionRecord, WireBody, WireExchange};
use regex::Regex;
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

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-amz-security-token",
];

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "token",
    "private_key",
];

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
            let lower = h.name.to_ascii_lowercase();
            if SENSITIVE_HEADERS.contains(&lower.as_str()) {
                if lower == "authorization" || lower == "proxy-authorization" {
                    let parts: Vec<&str> = h.value.splitn(2, ' ').collect();
                    let (scheme, raw) = if parts.len() == 2 {
                        (format!("{} ", parts[0]), parts[1])
                    } else {
                        (String::new(), h.value.as_str())
                    };
                    if !raw.starts_with("<REDACTED:") {
                        let cat = if scheme.trim().eq_ignore_ascii_case("bearer") {
                            "BEARER"
                        } else {
                            "AUTH"
                        };
                        let ph = self.placeholder_for(cat, raw);
                        h.value = format!("{scheme}{ph}");
                        records.push(RedactionRecord {
                            location: format!("{prefix}.{}", h.name),
                            category: cat.to_ascii_lowercase(),
                            placeholder: ph,
                        });
                    }
                } else if !h.value.starts_with("<REDACTED:") {
                    let cat = if lower.contains("cookie") { "COOKIE" } else { "HEADER" };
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
        let Ok(mut parsed) = url::Url::parse(url_str) else {
            return;
        };
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if pairs.is_empty() {
            return;
        }
        let mut changed = false;
        let mut new_pairs = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            let lower = k.to_ascii_lowercase();
            if (SENSITIVE_KEYS.contains(&lower.as_str()) || looks_like_jwt(&v))
                && !v.starts_with("<REDACTED:")
            {
                let ph = self.placeholder_for("QUERY_SECRET", &v);
                records.push(RedactionRecord {
                    location: format!("request.query.{k}"),
                    category: "query_secret".to_string(),
                    placeholder: ph.clone(),
                });
                new_pairs.push((k, ph));
                changed = true;
            } else {
                new_pairs.push((k, v));
            }
        }
        if changed {
            parsed.query_pairs_mut().clear().extend_pairs(new_pairs);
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
                self.scrub_json_value(prefix, value, records);
                if records.len() > before {
                    *raw = serde_json::to_string(value).ok();
                }
            }
            WireBody::FormUrlEncoded { fields, raw } => {
                let before = records.len();
                for (k, v) in fields.iter_mut() {
                    if SENSITIVE_KEYS.contains(&k.to_ascii_lowercase().as_str())
                        && !v.starts_with("<REDACTED:")
                    {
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
        path: &str,
        value: &mut serde_json::Value,
        records: &mut Vec<RedactionRecord>,
    ) {
        match value {
            serde_json::Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    let child_path = format!("{path}.{k}");
                    let lower = k.to_ascii_lowercase();
                    if SENSITIVE_KEYS.contains(&lower.as_str()) {
                        if let serde_json::Value::String(s) = v
                            && !s.is_empty()
                            && !s.starts_with("<REDACTED:")
                        {
                            let ph = self.placeholder_for("SECRET", s);
                            *s = ph.clone();
                            records.push(RedactionRecord {
                                location: child_path,
                                category: "json_secret".to_string(),
                                placeholder: ph,
                            });
                        }
                    } else {
                        self.scrub_json_value(&child_path, v, records);
                    }
                }
            }
            serde_json::Value::Array(items) => {
                for (idx, item) in items.iter_mut().enumerate() {
                    self.scrub_json_value(&format!("{path}[{idx}]"), item, records);
                }
            }
            serde_json::Value::String(s) if looks_like_jwt(s) && !s.starts_with("<REDACTED:") => {
                let ph = self.placeholder_for("JWT", s);
                *s = ph.clone();
                records.push(RedactionRecord {
                    location: path.to_string(),
                    category: "jwt".to_string(),
                    placeholder: ph,
                });
            }
            _ => {}
        }
    }
}

fn looks_like_jwt(s: &str) -> bool {
    let trimmed = s.trim();
    if !trimmed.starts_with("eyJ") {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    parts.len() == 3 && parts[0].len() >= 8 && parts[1].len() >= 8
}

/// Scans arbitrary text (cassette, source, or diff) for unredacted secret patterns.
///
/// Hardened against G-04 control-character / ANSI escape token-join evasion by scanning both
/// the raw content and a sanitized copy with ANSI CSI sequences (`\x1b\[[0-9;]*[A-Za-z]`) and
/// ASCII control characters (`\x00..\x1f`, `\x7f`) stripped.
pub fn scan_for_unredacted_secrets(content: &str) -> Vec<String> {
    let patterns: &[(&str, &str)] = &[
        ("jwt", r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
        ("github_token", r"gh[pousr]_[A-Za-z0-9]{20,}"),
        ("aws_access_key", r"AKIA[0-9A-Z]{16}"),
        ("stripe_live_key", r"sk_live_[A-Za-z0-9]{16,}"),
        ("private_key_pem", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ];
    let stripped = strip_ansi_and_control_chars(content);
    let mut hits = Vec::new();
    for &(label, pat) in patterns {
        if let Ok(re) = Regex::new(pat)
            && (re.is_match(content) || re.is_match(&stripped))
        {
            hits.push(format!("detected unredacted {label} material"));
        }
    }
    hits
}

/// Strips ANSI CSI/OSC escape sequences, ASCII & Unicode control characters
/// (excluding `\n`, `\r`, `\t`), and zero-width join-bypass characters.
pub fn strip_control_chars(input: &str) -> String {
    let no_osc = match RE_ANSI_OSC.as_ref() {
        Some(re) => re.replace_all(input, ""),
        None => std::borrow::Cow::Borrowed(input),
    };
    let no_csi = match RE_ANSI_CSI.as_ref() {
        Some(re) => re.replace_all(&no_osc, ""),
        None => no_osc,
    };
    no_csi
        .chars()
        .filter(|&c| {
            if matches!(c, '\n' | '\r' | '\t') {
                return true;
            }
            if c.is_control() {
                return false;
            }
            !matches!(c, '\u{00AD}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}')
        })
        .collect()
}

fn strip_ansi_and_control_chars(input: &str) -> String {
    strip_control_chars(input)
        .chars()
        .filter(|&c| !matches!(c, '\n' | '\r' | '\t'))
        .collect()
}

static RE_ANSI_CSI: std::sync::LazyLock<Option<Regex>> =
    std::sync::LazyLock::new(|| Regex::new(r"\x1b\[[0-9;]*[A-Za-z]").ok());
static RE_ANSI_OSC: std::sync::LazyLock<Option<Regex>> =
    std::sync::LazyLock::new(|| Regex::new(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)").ok());
static RE_URL_USERINFO: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
    Regex::new(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s@?#]+)@").ok()
});
static RE_PEM_BLOCK: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
    Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----").ok()
});
static RE_PEM_HEADER: std::sync::LazyLock<Option<Regex>> =
    std::sync::LazyLock::new(|| Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").ok());
static RE_JWT: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*").ok()
});
static RE_ISSUED_TOKEN: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
    Regex::new(
        r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})",
    )
    .ok()
});
static RE_AUTH_SCHEME: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
    Regex::new(r"(?i)\b(Bearer|Basic)\s+([^\s,;]+)").ok()
});
static RE_KV_SECRET: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
    Regex::new(
        r#"(?i)(^|[^A-Za-z0-9_-]|--)(api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|private[_-]?key|authorization|password|passwd|secret|token)(\s*[=:]\s*)([^\s"'&,;]+)"#,
    )
    .ok()
});
static RE_EMAIL: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").ok()
});

fn redact_secrets_once(input: &str, include_emails: bool) -> String {
    let mut s = strip_control_chars(input);

    if let Some(re) = RE_URL_USERINFO.as_ref() {
        s = re.replace_all(&s, "$1").into_owned();
    }
    if let Some(re) = RE_PEM_BLOCK.as_ref() {
        s = re.replace_all(&s, "<REDACTED:PRIVATE_KEY>").into_owned();
    }
    if let Some(re) = RE_PEM_HEADER.as_ref() {
        s = re.replace_all(&s, "<REDACTED:PRIVATE_KEY>").into_owned();
    }
    if let Some(re) = RE_JWT.as_ref() {
        s = re.replace_all(&s, "<REDACTED:JWT>").into_owned();
    }
    if let Some(re) = RE_ISSUED_TOKEN.as_ref() {
        s = re.replace_all(&s, "<REDACTED:TOKEN>").into_owned();
    }
    if let Some(re) = RE_AUTH_SCHEME.as_ref() {
        s = re
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let scheme = caps.get(1).map_or("", |m| m.as_str());
                let val = caps.get(2).map_or("", |m| m.as_str());
                if val.starts_with("<REDACTED") {
                    format!("{scheme} {val}")
                } else {
                    format!("{scheme} <REDACTED:AUTH>")
                }
            })
            .into_owned();
    }
    if let Some(re) = RE_KV_SECRET.as_ref() {
        s = re
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let prefix = caps.get(1).map_or("", |m| m.as_str());
                let key = caps.get(2).map_or("", |m| m.as_str());
                let sep = caps.get(3).map_or("", |m| m.as_str());
                let val = caps.get(4).map_or("", |m| m.as_str());
                if val.starts_with("<REDACTED") {
                    format!("{prefix}{key}{sep}{val}")
                } else {
                    format!("{prefix}{key}{sep}<REDACTED:SECRET>")
                }
            })
            .into_owned();
    }
    if include_emails
        && let Some(re) = RE_EMAIL.as_ref()
    {
        s = re.replace_all(&s, "<REDACTED:EMAIL>").into_owned();
    }
    s
}

/// Sanitizes control characters and redacts secrets, URL userinfo, and email addresses
/// to a fixed point so control-character join-bypass payloads (e.g. `tok\x1fen=secret`
/// or `alice@\x12example.com`) can never bypass redaction and rejoin on display.
///
/// Guaranteed idempotent: `redact(&redact(x)) == redact(x)`.
pub fn redact(input: &str) -> String {
    let mut current = input.to_string();
    for _ in 0..8 {
        let next = redact_secrets_once(&current, true);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

fn is_sensitive_argv_flag(flag: &str) -> bool {
    matches!(
        flag.to_ascii_lowercase().as_str(),
        "--api-key"
            | "--apikey"
            | "--key"
            | "--token"
            | "--secret"
            | "--password"
            | "--passwd"
            | "--authorization"
            | "--auth"
            | "--access-token"
            | "--refresh-token"
            | "--client-secret"
            | "--id-token"
            | "--private-key"
            | "--bearer"
    )
}

fn redact_argv_token(raw: &str) -> String {
    let mut current = raw.to_string();
    for _ in 0..8 {
        let next = redact_secrets_once(&current, false);
        if next == current {
            break;
        }
        current = next;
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

fn shorten_home_prefix(input: &str, home_dir: &str) -> String {
    let trimmed = home_dir.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return input.to_string();
    }
    let with_slash = format!("{trimmed}/");
    let mut s = input.replace(&with_slash, "~/");
    let with_backslash = format!("{trimmed}\\");
    s = s.replace(&with_backslash, "~/");

    // Also replace standalone `$HOME` occurrences not followed by path/identifier chars.
    let mut out = String::with_capacity(s.len());
    let mut rest = s.as_str();
    while let Some(idx) = rest.find(trimmed) {
        out.push_str(&rest[..idx]);
        let after_idx = idx + trimmed.len();
        let next_char = rest[after_idx..].chars().next();
        let is_boundary = match next_char {
            None => true,
            Some(c) => !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')),
        };
        if is_boundary {
            out.push('~');
        } else {
            out.push_str(trimmed);
        }
        rest = &rest[after_idx..];
    }
    out.push_str(rest);
    out
}

/// Scrubs privacy-sensitive text by stripping control characters, shortening `$HOME`
/// prefixes to `~/`, and redacting email addresses (`user@host`) and secrets to fixed point.
pub fn scrub_privacy_text(input: &str, home_dir: Option<&str>) -> String {
    let mut current = input.to_string();
    for _ in 0..8 {
        let mut next = strip_control_chars(&current);
        if let Some(home) = home_dir {
            next = shorten_home_prefix(&next, home);
        }
        next = redact(&next);
        if next == current {
            break;
        }
        current = next;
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
}
