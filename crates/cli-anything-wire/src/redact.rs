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

fn strip_ansi_and_control_chars(input: &str) -> String {
    let no_csi = match Regex::new(r"\x1b\[[0-9;]*[A-Za-z]") {
        Ok(re) => re.replace_all(input, "").into_owned(),
        Err(_) => input.to_string(),
    };
    no_csi
        .chars()
        .filter(|&c| {
            let cp = c as u32;
            !(cp <= 0x1f || cp == 0x7f)
        })
        .collect()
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
        let split_jwt = "eyJhbGciOi\x07JIUzI1NiJ9.eyJzdWI\x00iOiIxMjM0NTY3ODkwIn0.sig12345";
        let jwt_hits = scan_for_unredacted_secrets(split_jwt);
        assert!(jwt_hits.iter().any(|h| h.contains("jwt")));

        let ansi_aws = "AKIA\x1b[31mIOSFODNN7\x1b[0mEXAMPLE";
        let aws_hits = scan_for_unredacted_secrets(ansi_aws);
        assert!(aws_hits.iter().any(|h| h.contains("aws_access_key")));

        let bell_stripe = "sk_live_\x07abcdef1234567890\x7fxyz";
        let stripe_hits = scan_for_unredacted_secrets(bell_stripe);
        assert!(stripe_hits.iter().any(|h| h.contains("stripe_live_key")));
    }
}
