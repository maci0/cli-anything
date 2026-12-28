//! Deterministic HTML form, CSRF, OpenAPI-discovery, and SSH-remote extraction.
//!
//! These helpers never evaluate scripts or submit forms. They only parse public HTML/JS
//! so live-web synthesis can recover session login fields, CSRF placements, published
//! OpenAPI documents, and documented SSH remotes from the site itself.

use crate::js_ast::JsEndpointCandidate;
use crate::js_shapes::{FieldShape, FieldType, RequestShape};
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// One HTML form control recovered from a `<form>` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlFormField {
    pub name: String,
    pub input_type: String,
    pub value: Option<String>,
    pub required: bool,
}

/// One HTML `<form>` with action, method, and named controls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlForm {
    pub method: String,
    pub action: String,
    pub fields: Vec<HtmlFormField>,
}

/// CSRF placement recovered from HTML meta tags, hidden inputs, or JS header names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HtmlCsrfSignals {
    pub header_name: Option<String>,
    pub field_names: Vec<String>,
}

/// Documented SSH remote or forced-command discovered in public HTML.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SshRemote {
    pub user_host: String,
    pub command: Option<String>,
}

fn form_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?is)<form\b([^>]*)>(.*?)</form>"#).ok())
        .as_ref()
}

fn attr_re(name: &str) -> Option<Regex> {
    Regex::new(&format!(
        r#"(?is)\b{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))"#
    ))
    .ok()
}

fn capture_attr(attrs: &str, name: &str) -> Option<String> {
    let re = attr_re(name)?;
    let cap = re.captures(attrs)?;
    cap.get(1)
        .or_else(|| cap.get(2))
        .or_else(|| cap.get(3))
        .map(|m| html_unescape(m.as_str().trim()))
}

fn html_unescape(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

fn control_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?is)<(input|select|textarea)\b([^>]*)>"#).ok())
        .as_ref()
}

/// Extracts HTML forms, including named controls, from a public document.
pub fn extract_html_forms(html: &str) -> Vec<HtmlForm> {
    let Some(form_re) = form_re() else {
        return Vec::new();
    };
    let Some(control_re) = control_re() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for cap in form_re.captures_iter(html) {
        let attrs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let body = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let method = capture_attr(attrs, "method")
            .map(|m| m.to_ascii_uppercase())
            .filter(|m| matches!(m.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE"))
            .unwrap_or_else(|| "GET".to_string());
        let action = capture_attr(attrs, "action").unwrap_or_default();
        let mut fields = Vec::new();
        let mut seen = BTreeSet::new();
        for ctrl in control_re.captures_iter(body) {
            let tag = ctrl
                .get(1)
                .map(|m| m.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            let cattrs = ctrl.get(2).map(|m| m.as_str()).unwrap_or("");
            let Some(name) = capture_attr(cattrs, "name").filter(|n| !n.is_empty()) else {
                continue;
            };
            if !seen.insert(name.clone()) {
                continue;
            }
            let input_type = if tag == "input" {
                capture_attr(cattrs, "type")
                    .unwrap_or_else(|| "text".to_string())
                    .to_ascii_lowercase()
            } else {
                tag
            };
            if matches!(input_type.as_str(), "submit" | "button" | "image" | "reset") {
                continue;
            }
            let required = cattrs.to_ascii_lowercase().contains("required");
            let value = capture_attr(cattrs, "value");
            fields.push(HtmlFormField {
                name,
                input_type,
                value,
                required,
            });
        }
        out.push(HtmlForm {
            method,
            action,
            fields,
        });
        if out.len() >= 64 {
            break;
        }
    }
    out
}

fn field_type_for(input_type: &str) -> FieldType {
    match input_type {
        "number" | "range" => FieldType::Number,
        "checkbox" => FieldType::Boolean,
        _ => FieldType::String,
    }
}

fn is_csrf_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("csrf")
        || lower.contains("xsrf")
        || lower == "authenticity_token"
        || lower == "_token"
        || lower == "nonce"
}

/// Resolves a form `action` against the page URL. Empty actions submit to the current path.
pub fn resolve_form_action(page_url: &str, action: &str) -> Option<String> {
    let base = url::Url::parse(page_url).ok()?;
    let trimmed = action.trim();
    let resolved = if trimmed.is_empty() || trimmed == "." {
        base.clone()
    } else {
        base.join(trimmed).ok()?
    };
    if !matches!(resolved.scheme(), "http" | "https") {
        return None;
    }
    if resolved.origin() != base.origin() {
        return None;
    }
    let path = resolved.path();
    if path.is_empty() {
        Some("/".to_string())
    } else {
        Some(path.to_string())
    }
}

/// Query pairs encoded on a form `action` URL (`/login?next=/` → `next=/`).
pub fn form_action_query_fields(page_url: &str, action: &str) -> Vec<(String, String)> {
    let Ok(base) = url::Url::parse(page_url) else {
        return Vec::new();
    };
    let trimmed = action.trim();
    let resolved = if trimmed.is_empty() {
        base
    } else if let Ok(joined) = base.join(trimmed) {
        joined
    } else {
        return Vec::new();
    };
    resolved
        .query_pairs()
        .filter(|(k, _)| !k.is_empty() && k.len() <= 64)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// Converts recovered HTML forms into request shapes with query or body fields.
pub fn html_forms_to_request_shapes(page_url: &str, forms: &[HtmlForm]) -> Vec<RequestShape> {
    let mut out = Vec::new();
    for form in forms {
        let Some(path) = resolve_form_action(page_url, &form.action) else {
            continue;
        };
        if path == "/" && form.fields.is_empty() {
            continue;
        }
        let mut query = Vec::new();
        let mut body = Vec::new();
        for field in &form.fields {
            let constant = field
                .value
                .as_ref()
                .filter(|v| {
                    !v.is_empty() && (field.input_type == "hidden" || is_csrf_name(&field.name))
                })
                .map(|v| Value::String(v.clone()));
            let shape = FieldShape {
                name: field.name.clone(),
                ty: field_type_for(&field.input_type),
                required: field.required,
                constant,
            };
            if form.method == "GET" {
                query.push(shape);
            } else {
                body.push(shape);
            }
        }
        if form.method != "GET" {
            for (name, value) in form_action_query_fields(page_url, &form.action) {
                if body.iter().any(|f| f.name == name) {
                    continue;
                }
                body.push(FieldShape {
                    name,
                    ty: FieldType::String,
                    required: false,
                    constant: Some(Value::String(value)),
                });
            }
        }
        out.push(RequestShape {
            method: form.method.clone(),
            path,
            operation: Some("html_form".to_string()),
            query,
            body,
            sends_json: false,
            multipart: form.fields.iter().any(|f| f.input_type == "file"),
        });
    }
    out
}

/// Recovers CSRF header names from `<meta>` tags and hidden input names from forms.
pub fn extract_html_csrf_signals(html: &str) -> HtmlCsrfSignals {
    let mut signals = HtmlCsrfSignals::default();
    static META_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = META_RE
        .get_or_init(|| {
            Regex::new(r#"(?is)<meta\b([^>]*\bname\s*=\s*["']([^"']*csrf[^"']*|csrf-token|xsrf-token)["'][^>]*)>"#)
                .ok()
        })
        .as_ref()
        && let Some(cap) = re.captures_iter(html).next()
    {
        let name = cap
            .get(2)
            .map(|m| m.as_str().to_ascii_lowercase())
            .unwrap_or_default();
        signals.header_name = Some(if name.contains("xsrf") {
            "X-XSRF-TOKEN".to_string()
        } else {
            "X-CSRF-Token".to_string()
        });
    }
    let mut fields = BTreeSet::new();
    for form in extract_html_forms(html) {
        for field in form.fields {
            if is_csrf_name(&field.name) {
                fields.insert(field.name);
            }
        }
    }
    signals.field_names = fields.into_iter().collect();
    signals
}

/// Finds OpenAPI/Swagger document URLs advertised by Swagger UI bootstraps or HTML links.
pub fn extract_openapi_document_urls(entry_url: &str, html: &str) -> Vec<String> {
    let Ok(base) = url::Url::parse(entry_url) else {
        return Vec::new();
    };
    let mut urls = BTreeSet::new();
    static SWAGGER_URL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = SWAGGER_URL_RE
        .get_or_init(|| {
            Regex::new(
                r#"(?is)(?:SwaggerUIBundle|swaggerUi)\s*\(\s*\{[^}]*\burl\s*:\s*['"]([^'"]+)['"]"#,
            )
            .ok()
        })
        .as_ref()
    {
        for cap in re.captures_iter(html) {
            if let Some(raw) = cap.get(1)
                && let Ok(resolved) = base.join(raw.as_str())
            {
                urls.insert(resolved.to_string());
            }
        }
    }
    static HREF_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = HREF_RE
        .get_or_init(|| {
            Regex::new(r#"(?is)\b(?:href|src)\s*=\s*['"]([^'"]*(?:openapi|swagger)[^'"]*\.(?:json|yaml|yml))['"]"#)
                .ok()
        })
        .as_ref()
    {
        for cap in re.captures_iter(html) {
            if let Some(raw) = cap.get(1)
                && let Ok(resolved) = base.join(raw.as_str())
            {
                urls.insert(resolved.to_string());
            }
        }
    }
    urls.into_iter().collect()
}

/// Well-known same-origin OpenAPI document paths probed during live-web discovery.
pub const WELL_KNOWN_OPENAPI_PATHS: &[&str] = &[
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/api/openapi.json",
    "/rpc/openapi.json",
];

/// Returns true when `body` looks like an OpenAPI or Swagger document.
pub fn looks_like_openapi_document(body: &str) -> bool {
    let trimmed = body.trim_start();
    if !(trimmed.starts_with('{')
        || trimmed.starts_with("openapi:")
        || trimmed.starts_with("swagger:"))
    {
        return false;
    }
    let lower = trimmed
        .get(..trimmed.len().min(4096))
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    (lower.contains("\"openapi\"")
        || lower.contains("openapi:")
        || lower.contains("\"swagger\"")
        || lower.contains("swagger:"))
        && (lower.contains("\"paths\"") || lower.contains("paths:"))
}

/// Extracts documented SSH remotes and `ssh user@host command` lines from public HTML.
pub fn extract_ssh_remotes(html: &str) -> Vec<SshRemote> {
    let mut out = BTreeSet::new();
    static SSH_CMD_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = SSH_CMD_RE
        .get_or_init(|| {
            Regex::new(r#"(?i)\bssh\s+([A-Za-z0-9._-]+@[A-Za-z0-9._-]+)(?:\s+([A-Za-z0-9._-]+))?"#)
                .ok()
        })
        .as_ref()
    {
        for cap in re.captures_iter(html) {
            let Some(user_host) = cap.get(1).map(|m| m.as_str().to_string()) else {
                continue;
            };
            let command = cap.get(2).map(|m| m.as_str().to_string());
            out.insert(SshRemote { user_host, command });
        }
    }
    static GIT_SSH_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = GIT_SSH_RE
        .get_or_init(|| Regex::new(r#"(?i)\b(?:ssh://)?([A-Za-z0-9._-]+@[A-Za-z0-9._-]+)(?::|/)[A-Za-z0-9._~/-]+\.git\b"#).ok())
        .as_ref()
    {
        for cap in re.captures_iter(html) {
            if let Some(user_host) = cap.get(1) {
                out.insert(SshRemote {
                    user_host: user_host.as_str().to_string(),
                    command: None,
                });
            }
        }
    }
    out.into_iter().collect()
}

/// Public `git clone` URLs advertised in HTML, including HTTPS and SSH remotes.
pub fn extract_git_clone_urls(html: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    static GIT_CLONE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = GIT_CLONE_RE
        .get_or_init(|| {
            Regex::new(
                r#"(?i)\bgit\s+clone\s+(?:--[A-Za-z0-9._=-]+\s+)*((?:ssh://|https?://|git@)[^\s<'"]+)"#,
            )
            .ok()
        })
        .as_ref()
    {
        for cap in re.captures_iter(html) {
            if let Some(url) = cap.get(1) {
                out.insert(url.as_str().trim_end_matches(['.', ',', ';']).to_string());
            }
        }
    }
    out.into_iter().collect()
}

/// Same-origin login/sign-in page URLs linked from public HTML.
pub fn extract_login_page_urls(entry_url: &str, html: &str) -> Vec<String> {
    let Ok(base) = url::Url::parse(entry_url) else {
        return Vec::new();
    };
    let mut urls = BTreeSet::new();
    static HREF_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = HREF_RE
        .get_or_init(|| Regex::new(r#"(?is)\bhref\s*=\s*['"]([^'"]+)['"]"#).ok())
        .as_ref()
    {
        for cap in re.captures_iter(html) {
            let Some(raw) = cap.get(1).map(|m| m.as_str().trim()) else {
                continue;
            };
            let Ok(resolved) = base.join(raw) else {
                continue;
            };
            if resolved.origin() != base.origin() {
                continue;
            }
            let path = resolved.path().to_ascii_lowercase();
            if path
                .split('/')
                .any(|s| matches!(s, "login" | "signin" | "sign-in" | "log-in"))
            {
                urls.insert(format!(
                    "{}{}",
                    resolved.origin().ascii_serialization(),
                    resolved.path()
                ));
            }
            if urls.len() >= 4 {
                break;
            }
        }
    }
    urls.into_iter().collect()
}

/// Records HTML form endpoints as method/path candidates.
pub fn html_forms_to_endpoints(page_url: &str, forms: &[HtmlForm]) -> Vec<JsEndpointCandidate> {
    let mut out = Vec::new();
    for form in forms {
        let Some(path) = resolve_form_action(page_url, &form.action) else {
            continue;
        };
        if path.len() <= 1 {
            continue;
        }
        out.push(JsEndpointCandidate {
            method: form.method.clone(),
            path,
            call_site: "html:form".to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_login_form_fields_and_csrf_hidden_input() {
        let html = r#"
            <form method="post" action="/login?next=/">
              <input type="hidden" name="csrf_token" value="tok_abc">
              <input type="text" name="user" required>
              <input type="password" name="passwd" required>
              <input type="hidden" name="next" value="/">
              <input type="submit" value="Login">
            </form>
        "#;
        let forms = extract_html_forms(html);
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].method, "POST");
        assert!(forms[0].fields.iter().any(|f| f.name == "user"));
        assert!(forms[0].fields.iter().any(|f| f.name == "passwd"));
        let csrf = extract_html_csrf_signals(html);
        assert!(csrf.field_names.iter().any(|n| n == "csrf_token"));
        let shapes = html_forms_to_request_shapes("https://example.test/login", &forms);
        assert_eq!(shapes[0].path, "/login");
        assert!(shapes[0].body.iter().any(|f| f.name == "user"));
        assert!(shapes[0].body.iter().any(|f| f.name == "next"));
        assert!(!shapes[0].sends_json);
        let login_urls = extract_login_page_urls(
            "https://example.test/",
            r#"<a href="/login?next=/">Login</a>"#,
        );
        assert_eq!(login_urls, vec!["https://example.test/login".to_string()]);
    }

    #[test]
    fn extracts_swagger_ui_openapi_url_and_ssh_command_lines() {
        let html = r#"
            <script>
              SwaggerUIBundle({ url: '/rpc/openapi.json', dom_id: '#swagger-ui' });
            </script>
            <pre>ssh git@example.test help
ssh git@example.test list-repos</pre>
        "#;
        let urls = extract_openapi_document_urls("https://example.test/rpc/swagger", html);
        assert!(urls.iter().any(|u| u.ends_with("/rpc/openapi.json")));
        let remotes = extract_ssh_remotes(html);
        assert!(remotes.iter().any(|r| r.command.as_deref() == Some("help")));
        assert!(
            remotes
                .iter()
                .any(|r| r.command.as_deref() == Some("list-repos"))
        );
        let clones = extract_git_clone_urls("git clone https://example.test/pkg.git");
        assert_eq!(clones, vec!["https://example.test/pkg.git".to_string()]);
    }
}
