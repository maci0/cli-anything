use cli_anything_ir::{
    AuthFlow, Cardinality, CliSpecDocument, Effects, EndpointSpec, PaginationStyle, ParamLocation,
    Severity, TargetSpec, remap_reserved_cli_flag,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;

static FALLBACK_SCHEMA_RE: std::sync::LazyLock<Option<Regex>> =
    std::sync::LazyLock::new(|| Regex::new(r"`[a-z0-9][a-z0-9_-]*\s+schema\b").ok());

/// Word and token budgets enforced by [`lint_skill`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillBudget {
    pub max_description_words: usize,
    pub max_body_words: usize,
    pub max_body_tokens: usize,
}

impl Default for SkillBudget {
    fn default() -> Self {
        Self {
            max_description_words: 65,
            max_body_words: 200,
            max_body_tokens: 450,
        }
    }
}

/// Single diagnostic emitted by [`lint_skill`] (`SKL001`–`SKL010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillLintFinding {
    pub code: String,
    pub severity: Severity,
    pub message: String,
}

/// Complete budget and accuracy lint report for an Agent `SKILL.md` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillLintReport {
    pub passed: bool,
    pub description_words: usize,
    pub body_words: usize,
    pub estimated_tokens: usize,
    pub findings: Vec<SkillLintFinding>,
}

const BOILERPLATE_PHRASES: &[&str] = &[
    "in this guide",
    "welcome to",
    "please note that",
    "this skill helps you",
    "this skill allows you",
    "as an ai",
    "as a language model",
    "let's get started",
    "without further ado",
    "in conclusion",
    "feel free to",
    "it is important to note",
];

const UNIVERSAL_FLAGS: &[&str] = &[
    "--limit",
    "--cursor",
    "--offset",
    "--fields",
    "--dry-run",
    "--yes",
    "--idempotency-key",
];

/// Runs deterministic `SKL001`–`SKL010` checks against an Agent `SKILL.md` document.
pub fn lint_skill(
    content: &str,
    clispec: Option<&CliSpecDocument>,
    budget: &SkillBudget,
) -> SkillLintReport {
    let mut findings = Vec::new();
    let normalized: Cow<'_, str> = if content.contains('\r') {
        Cow::Owned(content.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(content)
    };

    let (frontmatter, body) = parse_frontmatter(&normalized);
    let mut fm_name: Option<String> = None;
    let mut fm_description: Option<String> = None;

    // SKL001: Valid YAML frontmatter with kebab-case `name` and non-empty `description`.
    match frontmatter {
        None => {
            findings.push(SkillLintFinding {
                code: "SKL001".to_string(),
                severity: Severity::Error,
                message: "missing or unclosed YAML frontmatter delimited by '---'".to_string(),
            });
        }
        Some(fm) => {
            let fields = parse_simple_yaml_map(fm);
            match fields.get("name").map(|s| s.trim()) {
                Some(name) if !name.is_empty() && is_kebab_case(name) => {
                    fm_name = Some(name.to_string());
                }
                Some(name) if !name.is_empty() => {
                    fm_name = Some(name.to_string());
                    findings.push(SkillLintFinding {
                        code: "SKL001".to_string(),
                        severity: Severity::Error,
                        message: format!(
                            "frontmatter 'name' must be lowercase kebab-case, found '{name}'"
                        ),
                    });
                }
                _ => {
                    findings.push(SkillLintFinding {
                        code: "SKL001".to_string(),
                        severity: Severity::Error,
                        message: "frontmatter must declare non-empty 'name'".to_string(),
                    });
                }
            }
            match fields.get("description").map(|s| s.trim()) {
                Some(desc) if !desc.is_empty() => {
                    fm_description = Some(desc.to_string());
                }
                _ => {
                    findings.push(SkillLintFinding {
                        code: "SKL001".to_string(),
                        severity: Severity::Error,
                        message: "frontmatter must declare non-empty 'description'".to_string(),
                    });
                }
            }
        }
    }

    // SKL002: Frontmatter description word cap.
    let description_words = fm_description.as_deref().map_or(0, count_words);
    if description_words > budget.max_description_words {
        findings.push(SkillLintFinding {
            code: "SKL002".to_string(),
            severity: Severity::Error,
            message: format!(
                "frontmatter description has {description_words} words, exceeding budget of {}",
                budget.max_description_words
            ),
        });
    }

    // SKL003: Body word cap and estimated token cap.
    let body_words = count_words(body);
    let estimated_tokens = estimate_tokens(body, body_words);
    if body_words > budget.max_body_words {
        findings.push(SkillLintFinding {
            code: "SKL003".to_string(),
            severity: Severity::Error,
            message: format!(
                "skill body has {body_words} words, exceeding budget of {}",
                budget.max_body_words
            ),
        });
    }
    if estimated_tokens > budget.max_body_tokens {
        findings.push(SkillLintFinding {
            code: "SKL003".to_string(),
            severity: Severity::Error,
            message: format!(
                "skill body has ~{estimated_tokens} estimated tokens, exceeding budget of {}",
                budget.max_body_tokens
            ),
        });
    }

    // SKL004: Reject boilerplate filler phrases.
    let lower_all = normalized.to_ascii_lowercase();
    for &phrase in BOILERPLATE_PHRASES {
        if lower_all.contains(phrase) {
            findings.push(SkillLintFinding {
                code: "SKL004".to_string(),
                severity: Severity::Error,
                message: format!("boilerplate filler phrase detected: '{phrase}'"),
            });
        }
    }

    // SKL005: Must mention `<cli> schema` for offline runtime introspection.
    let mut cli_candidates: Vec<&str> = Vec::with_capacity(2);
    if let Some(spec) = clispec {
        cli_candidates.push(spec.name.as_str());
    } else if let Some(name) = fm_name.as_deref() {
        cli_candidates.push(name);
        if let Some(stripped) = name.strip_suffix("-cli")
            && !stripped.is_empty()
        {
            cli_candidates.push(stripped);
        }
    }
    let mentions_schema = if cli_candidates.is_empty() {
        FALLBACK_SCHEMA_RE
            .as_ref()
            .is_some_and(|re| re.is_match(body))
    } else {
        cli_candidates
            .iter()
            .any(|cli| body.contains(&format!("{cli} schema")))
    };
    if !mentions_schema {
        let expected = cli_candidates
            .first()
            .map_or_else(|| "`<cli> schema`".to_string(), |c| format!("`{c} schema`"));
        findings.push(SkillLintFinding {
            code: "SKL005".to_string(),
            severity: Severity::Error,
            message: format!("skill body must mention {expected} for runtime introspection"),
        });
    }

    // SKL006 & SKL007: Command existence and flag-dump checks when clispec is provided.
    let valid_cmds: Option<HashSet<&str>> = clispec.map(|spec| {
        let mut set = HashSet::with_capacity(spec.commands.len());
        for c in &spec.commands {
            set.insert(c.name.as_str());
        }
        set
    });
    if let (Some(spec), Some(valid_cmds)) = (clispec, valid_cmds.as_ref()) {
        for cmd_ref in extract_table_commands(body, &spec.name) {
            if !valid_cmds.contains(cmd_ref.as_str()) {
                let prefixed = format!("{} {cmd_ref}", spec.name);
                if !valid_cmds.contains(prefixed.as_str()) {
                    findings.push(SkillLintFinding {
                        code: "SKL006".to_string(),
                        severity: Severity::Error,
                        message: format!(
                            "unknown command '{cmd_ref}' in commands table is not declared in clispec"
                        ),
                    });
                }
            }
        }

        for cmd_ref in extract_recipe_unknown_commands(body, &spec.name, valid_cmds) {
            findings.push(SkillLintFinding {
                code: "SKL006".to_string(),
                severity: Severity::Error,
                message: format!(
                    "unknown command '{cmd_ref}' in recipe is not declared in clispec"
                ),
            });
        }

        // SKL007: Reject flag-dump duplication (>50% of command-specific flags).
        if body.contains("--") {
            let mut specific_flags: HashSet<&str> = HashSet::new();
            for c in &spec.commands {
                for a in &c.args {
                    let name = a.name.as_str();
                    if name.starts_with("--") && !UNIVERSAL_FLAGS.contains(&name) {
                        specific_flags.insert(name);
                    }
                }
            }
            if specific_flags.len() >= 6 {
                let mentioned = specific_flags
                    .iter()
                    .filter(|flag| body.contains(*flag))
                    .count();
                if mentioned * 2 > specific_flags.len() {
                    findings.push(SkillLintFinding {
                        code: "SKL007".to_string(),
                        severity: Severity::Warning,
                        message: format!(
                            "skill documents {mentioned}/{} command-specific flags (>50%); defer per-flag reference to `{} schema`",
                            specific_flags.len(),
                            spec.name
                        ),
                    });
                }
            }
        }
    }

    // SKL008: Static recipe block hygiene (balanced fences, non-empty recipe blocks, balanced quotes).
    check_recipe_hygiene(body, &mut findings);

    // SKL009: Zero unredacted secrets and zero local absolute machine paths.
    check_secrets_and_local_paths(&normalized, &mut findings);

    // SKL010: Relative markdown link hygiene (rejects empty, file://, absolute /, or ../ escapes).
    check_markdown_links(body, &mut findings);

    // SKL011 (frontmatter trigger quality): description must contain trigger/action vocabulary.
    check_description_trigger_vocabulary(fm_description.as_deref(), &mut findings);

    // SKL011 (recipe safety): destructive commands require --yes/--dry-run; zero raw secret flags in argv.
    check_recipe_safety(body, clispec, &mut findings);

    // SKL012 (autonomous safety): forbid unsafe autonomous bypass instructions in skill bodies.
    let body_offset = normalized.len() - body.len();
    check_unsafe_bypass_phrases(&lower_all[body_offset..], &mut findings);

    // SKL012 (token economy): flag prose sentences exceeding 35 words.
    check_sentence_verbosity(body, &mut findings);

    // SKL013 (clispec command freshness): inline backticked `<cli> <subcmd>` references must exist in clispec.
    if let (Some(spec), Some(valid_cmds)) = (clispec, valid_cmds.as_ref()) {
        check_backtick_command_references(body, spec, valid_cmds, &mut findings);
    }

    let passed = !findings.iter().any(|f| f.severity == Severity::Error);
    SkillLintReport {
        passed,
        description_words,
        body_words,
        estimated_tokens,
        findings,
    }
}

/// Lints `skill_md` against a [`CliSpecDocument`] using default budgets, including `SKL013`
/// verification that backticked `` `<cli> <subcmd>` `` references exist in `spec.commands`.
pub fn lint_skill_against_clispec(skill_md: &str, spec: &CliSpecDocument) -> SkillLintReport {
    lint_skill(skill_md, Some(spec), &SkillBudget::default())
}

/// Compiles a [`TargetSpec`] and its [`CliSpecDocument`] into an ultra-terse,
/// budget-verified `SKILL.md` (`<= 175` words, zero errors/warnings under [`lint_skill`]).
pub fn render_minimal_skill(target: &TargetSpec, spec: &CliSpecDocument) -> String {
    render_minimal_skill_inner(target, Some(spec))
}

pub(crate) fn render_minimal_skill_for_target(target: &TargetSpec) -> String {
    render_minimal_skill_inner(target, None)
}

fn render_minimal_skill_inner(target: &TargetSpec, spec: Option<&CliSpecDocument>) -> String {
    let skill_name = sanitize_kebab_name(&target.cli_name);
    let cli = &target.cli_name;
    let env_prefix = env_var_prefix(cli);

    let resource_summary = summarize_resources(target);
    let description = trim_to_word_budget(
        &format!(
            "Operate {cli} via `{cli}` CLI ({resource_summary}). Prefer over web UI; run `{cli} schema` for exact typed contracts."
        ),
        55,
    );

    let auth_line = render_compact_auth_line(target, cli, &env_prefix);

    let mut header = format!("# {cli}\n\n");
    if let Some(auth) = auth_line {
        header.push_str(&auth);
        header.push('\n');
    }
    header.push_str("Output: auto-JSON when piped; `-o toon` for lists; JSON errors on stderr.\n");
    header.push_str(&format!(
        "Flags/types: run `{cli} schema [cmd]` (offline, zero auth).\n"
    ));

    let recipes = build_recipes(target, spec);
    let gotchas = build_gotchas(target, &env_prefix);

    let base_table_header =
        "\n## Commands\n| Command | Effects | Notes |\n| :--- | :--- | :--- |\n";
    let base_words = count_words(&header)
        + count_words(base_table_header)
        + count_words(&recipes)
        + count_words(&gotchas);

    // Budget cap: keep total body <= 165 words (leaving headroom below 175/200 and 450 tokens).
    let max_body_words_target: usize = 165;
    let max_body_chars_target: usize = 1480;
    let base_chars = header.len() + base_table_header.len() + recipes.len() + gotchas.len();

    let mut table_rows = String::new();
    let mut used_words = base_words;
    let mut used_chars = base_chars;
    let mut omitted = 0usize;

    if target.endpoints.is_empty() {
        table_rows.push_str("| `doctor` | read | check readiness |\n");
        table_rows.push_str("| `schema` | read | print clispec v0.3 |\n");
    } else {
        let spec_cmd_names: Option<HashSet<&str>> = spec.map(|s| {
            let mut set = HashSet::with_capacity(s.commands.len());
            for c in &s.commands {
                set.insert(c.name.as_str());
            }
            set
        });
        let mut seen = HashSet::with_capacity(target.endpoints.len());
        for ep in &target.endpoints {
            if !seen.insert(ep.command_path.as_str()) {
                continue;
            }
            if let Some(names) = spec_cmd_names.as_ref()
                && !names.contains(ep.command_path.as_str())
            {
                continue;
            }
            if seen.len() > 10
                || used_words >= max_body_words_target
                || used_chars >= max_body_chars_target
            {
                omitted += 1;
                continue;
            }
            let row = format!(
                "| `{}` | {} | {} |\n",
                ep.command_path,
                compact_effect_label(ep.effects),
                compact_endpoint_note(ep)
            );
            let rw = count_words(&row);
            if used_words + rw <= max_body_words_target
                && used_chars + row.len() <= max_body_chars_target
            {
                table_rows.push_str(&row);
                used_words += rw;
                used_chars += row.len();
            } else {
                omitted += 1;
            }
        }
    }

    let mut body = String::with_capacity(
        header.len()
            + base_table_header.len()
            + table_rows.len()
            + recipes.len()
            + gotchas.len()
            + 64,
    );
    body.push_str(&header);
    body.push_str(base_table_header);
    body.push_str(&table_rows);
    if omitted > 0 {
        let more_line = format!("\n+{omitted} more commands: run `{cli} schema`.\n");
        if used_words + count_words(&more_line) <= 172 && used_chars + more_line.len() <= 1600 {
            body.push_str(&more_line);
        }
    }
    body.push_str(&recipes);
    body.push_str(&gotchas);

    format!("---\nname: {skill_name}\ndescription: {description}\n---\n\n{body}")
}

/// Renders the Tier 2 on-demand `references/workflows.md` guide for a [`TargetSpec`].
pub fn render_workflows_reference(target: &TargetSpec) -> String {
    let cli = &target.cli_name;
    let env_prefix = env_var_prefix(cli);

    let mut out = String::with_capacity(1024 + target.endpoints.len() * 96);
    let _ = writeln!(out, "# `{cli}` Workflows Reference\n");
    out.push_str(
        "On-demand Tier 2 reference for multi-step operations, environment configuration, and safety rails.\n\n",
    );

    // 1. Auth & Environment
    out.push_str("## 1. Environment & Authentication\n\n");
    out.push_str("| Variable | Purpose |\n");
    out.push_str("| :--- | :--- |\n");
    let _ = writeln!(
        out,
        "| `{env_prefix}_BASE_URL` | Override base URL (default `{}`; use `http://127.0.0.1:<port>` for offline replay) |",
        sanitize_no_local_path(&target.base_url)
    );
    let _ = writeln!(
        out,
        "| `{env_prefix}_READ_ONLY` | Set to `1` or `true` to block all mutating commands (`policy_denied`, exit `10`) |"
    );
    let mut seen_vars: BTreeSet<String> = BTreeSet::new();
    append_workflow_auth_rows(&target.auth, &env_prefix, false, &mut seen_vars, &mut out);
    for alt in &target.auth_alternatives {
        append_workflow_auth_rows(alt, &env_prefix, true, &mut seen_vars, &mut out);
    }
    out.push('\n');

    // 2. Endpoint Catalog
    out.push_str("## 2. Endpoint Catalog\n\n");
    if target.endpoints.is_empty() {
        out.push_str("No remote endpoints discovered yet. Inspect built-ins with `schema`.\n\n");
    } else {
        out.push_str("| Command | HTTP | Path | Effects | Destructive |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
        for ep in &target.endpoints {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | `{}` | {} |",
                ep.command_path,
                ep.method,
                ep.path_template,
                effect_name(ep.effects),
                if ep.destructive {
                    "yes (`--yes`)"
                } else {
                    "no"
                }
            );
        }
        out.push('\n');
    }

    // 3. Safe Mutation & Output Workflows
    out.push_str("## 3. Safe Mutation & Output Modes\n\n");
    out.push_str("1. Discover exact flags and types offline:\n");
    let _ = writeln!(out, "   ```sh\n   {cli} schema\n   ```");
    out.push_str("2. Preview any mutating request without side effects using `--dry-run` (sensitive headers are redacted).\n");
    out.push_str("3. Supply `--idempotency-key <key>` on `non_idempotent` commands before retrying network timeouts.\n");
    out.push_str("4. Pass `--yes` on destructive commands when running without an interactive TTY (otherwise exits `6` with `confirmation_required`).\n");
    out.push_str("5. Narrow wide responses with `--fields col1,col2` and compact lists with `-o toon` or `-o ndjson`.\n");

    if !target.unknowns.is_empty() {
        out.push_str("\n## 4. Residual Unknowns\n\n");
        for u in &target.unknowns {
            let _ = writeln!(
                out,
                "- **{}** (`{}`): {} Suggested action: {}",
                u.id, u.kind, u.question, u.suggested_action
            );
        }
    }

    out
}

fn compact_auth_env_token(auth: &AuthFlow, env_prefix: &str) -> Option<String> {
    match auth {
        AuthFlow::None => None,
        AuthFlow::BearerToken { env_var, .. } | AuthFlow::ApiKey { env_var, .. } => {
            Some(format!("`{env_var}`"))
        }
        AuthFlow::BasicAuth { env_var } => Some(format!("`{env_var}` (`user:pass`)")),
        AuthFlow::OAuth2Pkce { .. } | AuthFlow::OAuth2DeviceCode { .. } => {
            Some(format!("`{env_prefix}_TOKEN`"))
        }
        AuthFlow::BrowserSession { .. } | AuthFlow::PasswordLogin { .. } => {
            Some(format!("`{env_prefix}_COOKIE`"))
        }
        AuthFlow::MutualTls {
            cert_env_var,
            key_env_var,
        } => Some(format!("`{cert_env_var}`+`{key_env_var}`")),
        AuthFlow::HmacSigning { .. } => Some(format!("`{env_prefix}_API_SECRET`")),
    }
}

fn render_compact_auth_line(target: &TargetSpec, cli: &str, env_prefix: &str) -> Option<String> {
    if matches!(target.auth, AuthFlow::PasswordLogin { .. }) {
        return Some(format!(
            "Auth: `{cli} auth login --username <user> --password-stdin`. Check: `{cli} auth status`."
        ));
    }
    let mut env_tokens: Vec<String> = Vec::new();
    if let Some(tok) = compact_auth_env_token(&target.auth, env_prefix) {
        env_tokens.push(tok);
    }
    for alt in &target.auth_alternatives {
        if let Some(tok) = compact_auth_env_token(alt, env_prefix)
            && !env_tokens.contains(&tok)
        {
            env_tokens.push(tok);
        }
    }
    let first = env_tokens.first()?;
    if env_tokens.len() == 1 {
        Some(format!(
            "Auth: set {first} env var. Check: `{cli} auth status`."
        ))
    } else {
        let alts: Vec<&str> = env_tokens
            .iter()
            .skip(1)
            .take(3)
            .map(String::as_str)
            .collect();
        Some(format!(
            "Auth: set {first} (or {}). Check: `{cli} auth status`.",
            alts.join(", ")
        ))
    }
}

fn append_workflow_auth_rows(
    auth: &AuthFlow,
    env_prefix: &str,
    is_alternative: bool,
    seen_vars: &mut BTreeSet<String>,
    out: &mut String,
) {
    let suffix = if is_alternative { " (alternative)" } else { "" };
    match auth {
        AuthFlow::None => {}
        AuthFlow::BearerToken { env_var, .. } => {
            if seen_vars.insert(env_var.clone()) {
                out.push_str(&format!(
                    "| `{env_var}` | Bearer token sent in `Authorization` header{suffix} (never pass secrets in argv) |\n"
                ));
            }
        }
        AuthFlow::BasicAuth { env_var } => {
            if seen_vars.insert(env_var.clone()) {
                out.push_str(&format!(
                    "| `{env_var}` | HTTP Basic credentials (`user:pass`) sent in `Authorization` header{suffix} (never pass secrets in argv) |\n"
                ));
            }
        }
        AuthFlow::ApiKey {
            env_var,
            name,
            placement,
        } => {
            if seen_vars.insert(env_var.clone()) {
                out.push_str(&format!(
                    "| `{env_var}` | API key sent via `{name}` ({placement:?}){suffix} (never pass secrets in argv) |\n"
                ));
            }
        }
        AuthFlow::OAuth2Pkce { token_url, .. } | AuthFlow::OAuth2DeviceCode { token_url, .. } => {
            let var = format!("{env_prefix}_TOKEN");
            if seen_vars.insert(var.clone()) {
                out.push_str(&format!(
                    "| `{var}` | OAuth2 access token{suffix} (token endpoint: `{token_url}`) |\n"
                ));
            }
        }
        AuthFlow::PasswordLogin { login_path, .. } => {
            for (name, meaning) in [
                ("USERNAME", "Default username for `auth login`"),
                (
                    "PASSWORD",
                    "Password for `auth login` when `--password-stdin` is absent",
                ),
                (
                    "COOKIE",
                    "Session cookie header overriding the stored session",
                ),
            ] {
                let var = format!("{env_prefix}_{name}");
                if seen_vars.insert(var.clone()) {
                    out.push_str(&format!(
                        "| `{var}` | {meaning}{suffix} (`{login_path}`) |\n"
                    ));
                }
            }
        }
        AuthFlow::BrowserSession { csrf_header, .. } => {
            let var = format!("{env_prefix}_COOKIE");
            if seen_vars.insert(var.clone()) {
                out.push_str(&format!(
                    "| `{var}` | Session cookie header value{suffix} |\n"
                ));
            }
            if let Some(csrf) = csrf_header {
                let csrf_var = format!("{env_prefix}_CSRF_TOKEN");
                if seen_vars.insert(csrf_var.clone()) {
                    out.push_str(&format!(
                        "| `{csrf_var}` | CSRF token sent in `{csrf}` header{suffix} |\n"
                    ));
                }
            }
        }
        AuthFlow::MutualTls {
            cert_env_var,
            key_env_var,
        } => {
            if seen_vars.insert(cert_env_var.clone()) {
                out.push_str(&format!(
                    "| `{cert_env_var}` | Client certificate path/material{suffix} |\n"
                ));
            }
            if seen_vars.insert(key_env_var.clone()) {
                out.push_str(&format!(
                    "| `{key_env_var}` | Client private key path/material{suffix} |\n"
                ));
            }
        }
        AuthFlow::HmacSigning { algorithm, .. } => {
            let var = format!("{env_prefix}_API_SECRET");
            if seen_vars.insert(var.clone()) {
                out.push_str(&format!(
                    "| `{var}` | HMAC signing secret (`{algorithm}`){suffix} |\n"
                ));
            }
        }
    }
}

fn has_required_secret_flag(ep: &EndpointSpec) -> bool {
    ep.params.iter().any(|p| {
        p.required && SECRET_ARGV_FLAGS.contains(&p.cli_flag.to_ascii_lowercase().as_str())
    })
}

fn build_recipes(target: &TargetSpec, spec: Option<&CliSpecDocument>) -> String {
    let cli = &target.cli_name;
    let mut lines: Vec<String> = Vec::with_capacity(3);
    let has_cmd = |path: &str| spec.is_none_or(|s| s.commands.iter().any(|c| c.name == path));

    // Pick a read/list endpoint if available (preferring endpoints without secret-named required flags).
    if let Some(ep) = target
        .endpoints
        .iter()
        .find(|e| {
            e.effects == Effects::ReadOnly
                && e.cardinality == Some(Cardinality::Unbounded)
                && !has_required_secret_flag(e)
        })
        .or_else(|| {
            target
                .endpoints
                .iter()
                .find(|e| e.effects == Effects::ReadOnly && !has_required_secret_flag(e))
        })
        .or_else(|| {
            target
                .endpoints
                .iter()
                .find(|e| e.effects == Effects::ReadOnly)
        })
        && has_cmd(&ep.command_path)
    {
        let mut cmd = format!("{cli} {}", ep.command_path);
        append_required_example_flags(&mut cmd, ep, 2);
        if ep.cardinality == Some(Cardinality::Unbounded) {
            cmd.push_str(" --limit 10 -o toon");
        }
        lines.push(cmd);
    }

    // Pick a mutating endpoint with --dry-run (safe copy-paste recipe).
    if let Some(ep) = target
        .endpoints
        .iter()
        .find(|e| e.effects == Effects::NonIdempotent && !has_required_secret_flag(e))
        .or_else(|| {
            target
                .endpoints
                .iter()
                .find(|e| e.effects != Effects::ReadOnly && !has_required_secret_flag(e))
        })
        .or_else(|| {
            target
                .endpoints
                .iter()
                .find(|e| e.effects == Effects::NonIdempotent)
        })
        .or_else(|| {
            target
                .endpoints
                .iter()
                .find(|e| e.effects != Effects::ReadOnly)
        })
        && has_cmd(&ep.command_path)
    {
        let mut cmd = format!("{cli} {}", ep.command_path);
        append_required_example_flags(&mut cmd, ep, 2);
        if ep.effects == Effects::NonIdempotent {
            cmd.push_str(" --idempotency-key k1");
        }
        cmd.push_str(" --dry-run");
        lines.push(cmd);
    }

    // If destructive endpoint is distinct from the mutating one already added, show --yes --dry-run.
    if let Some(ep) = target
        .endpoints
        .iter()
        .find(|e| e.destructive && !has_required_secret_flag(e))
        .or_else(|| target.endpoints.iter().find(|e| e.destructive))
        && has_cmd(&ep.command_path)
        && !lines
            .iter()
            .any(|l| l.starts_with(&format!("{cli} {}", ep.command_path)))
    {
        let mut cmd = format!("{cli} {}", ep.command_path);
        append_required_example_flags(&mut cmd, ep, 1);
        cmd.push_str(" --yes --dry-run");
        lines.push(cmd);
    }

    if lines.is_empty() {
        lines.push(format!("{cli} doctor -o json"));
        lines.push(format!("{cli} schema"));
    }

    format!("\n## Recipes\n```sh\n{}\n```\n", lines.join("\n"))
}

fn append_required_example_flags(cmd: &mut String, ep: &EndpointSpec, max_flags: usize) {
    let mut added = 0usize;
    for p in &ep.params {
        if !p.required || added >= max_flags {
            continue;
        }
        if SECRET_ARGV_FLAGS.contains(&p.cli_flag.to_ascii_lowercase().as_str()) {
            continue;
        }
        let sample = match p.param_type.as_str() {
            "integer" => "1".to_string(),
            "number" => "1.0".to_string(),
            "boolean" => "true".to_string(),
            _ => match p.location {
                ParamLocation::Path => "item_1".to_string(),
                _ => "\"example\"".to_string(),
            },
        };
        if p.cli_flag.starts_with('-') {
            let flag = remap_reserved_cli_flag(ep, &p.cli_flag);
            cmd.push_str(&format!(" {flag} {sample}"));
        } else {
            cmd.push_str(&format!(" {sample}"));
        }
        added += 1;
    }
}

fn build_gotchas(target: &TargetSpec, env_prefix: &str) -> String {
    let mut out = String::from("\n## Gotchas\n");
    if target
        .endpoints
        .iter()
        .any(|e| e.effects == Effects::NonIdempotent)
    {
        out.push_str("- `*` non-idempotent: pass `--idempotency-key` before retrying.\n");
    }
    out.push_str(&format!(
        "- Set `{env_prefix}_READ_ONLY=1` or `--read-only` for read-only runs.\n"
    ));
    out.push_str("- Workflows: [references/workflows.md](references/workflows.md).\n");
    out
}

fn compact_effect_label(effects: Effects) -> &'static str {
    match effects {
        Effects::ReadOnly => "read",
        Effects::Idempotent => "idemp",
        Effects::NonIdempotent => "write*",
    }
}

fn effect_name(effects: Effects) -> &'static str {
    match effects {
        Effects::ReadOnly => "read_only",
        Effects::Idempotent => "idempotent",
        Effects::NonIdempotent => "non_idempotent",
    }
}

fn compact_endpoint_note(ep: &EndpointSpec) -> String {
    if ep.cardinality == Some(Cardinality::Unbounded) {
        if let Some(pag) = &ep.pagination {
            return match pag.style {
                PaginationStyle::Cursor => "`--limit`, `--cursor`, `--fields`".to_string(),
                PaginationStyle::Offset => "`--limit`, `--offset`, `--fields`".to_string(),
                PaginationStyle::None => "`--limit`, `--fields`".to_string(),
            };
        }
        return "`--limit`, `--fields`".to_string();
    }
    if ep.destructive {
        return "requires `--yes`".to_string();
    }
    if ep.effects == Effects::NonIdempotent {
        return "`--idempotency-key`, `--dry-run`".to_string();
    }
    if ep.effects == Effects::Idempotent {
        return "`--dry-run`".to_string();
    }
    "single record".to_string()
}

fn summarize_resources(target: &TargetSpec) -> String {
    let mut resources: Vec<&str> = Vec::new();
    for ep in &target.endpoints {
        if let Some(first) = ep.command_path.split_whitespace().next()
            && !resources.contains(&first)
        {
            resources.push(first);
        }
        if resources.len() >= 4 {
            break;
        }
    }
    if resources.is_empty() {
        "inspect and verify endpoints".to_string()
    } else {
        format!("manage {}", resources.join(", "))
    }
}

fn sanitize_kebab_name(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "generated-cli".to_string()
    } else {
        trimmed
    }
}

pub(crate) fn env_var_prefix(cli_name: &str) -> String {
    let mut out = String::new();
    for ch in cli_name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "CLI".to_string()
    } else if trimmed.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        format!("CLI_{trimmed}")
    } else {
        trimmed
    }
}

fn sanitize_no_local_path(s: &str) -> String {
    if s.contains("/Users/") || s.contains("/home/") || s.contains(":\\Users\\") {
        "https://api.example.com".to_string()
    } else {
        s.to_string()
    }
}

fn trim_to_word_budget(text: &str, max_words: usize) -> String {
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.len() <= max_words {
        text.to_string()
    } else {
        words[..max_words].join(" ")
    }
}

fn parse_frontmatter(input: &str) -> (Option<&str>, &str) {
    let Some(rest) = input.strip_prefix("---\n") else {
        return (None, input);
    };
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        let trimmed = line.trim_end_matches('\n');
        if trimmed == "---" {
            let fm = &rest[..offset];
            let body = &rest[offset + line.len()..];
            return (Some(fm), body);
        }
        offset += line.len();
    }
    if let Some(stripped) = rest.strip_suffix("\n---") {
        return (Some(stripped), "");
    }
    (None, input)
}

fn parse_simple_yaml_map(fm: &str) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    let mut current_key: Option<String> = None;

    for line in fm.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some(key) = &current_key
        {
            let entry = map.entry(key.clone()).or_insert_with(String::new);
            if !entry.is_empty() {
                entry.push(' ');
            }
            entry.push_str(trimmed);
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim();
            let cleaned = if val == ">" || val == "|" || val == ">-" || val == "|-" {
                String::new()
            } else {
                unquote_yaml_scalar(val)
            };
            map.insert(key.clone(), cleaned);
            current_key = Some(key);
        }
    }
    map
}

fn unquote_yaml_scalar(val: &str) -> String {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        val[1..val.len() - 1].to_string()
    } else {
        val.to_string()
    }
}

fn is_kebab_case(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn count_words(text: &str) -> usize {
    text.split_whitespace()
        .filter(|tok| tok.chars().any(char::is_alphanumeric))
        .count()
}

fn estimate_tokens(body: &str, body_words: usize) -> usize {
    let char_est = body.trim().chars().count().div_ceil(4);
    let word_est = (body_words * 4).div_ceil(3);
    char_est.max(word_est)
}

fn extract_table_commands(body: &str, cli_name: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let mut in_fence = false;
    let mut in_cmd_table = false;

    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            in_cmd_table = false;
            continue;
        }
        if in_fence {
            continue;
        }
        if !trimmed.starts_with('|') {
            in_cmd_table = false;
            continue;
        }

        let cells: Vec<&str> = trimmed
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        let Some(&first) = cells.first() else {
            continue;
        };

        let first_lower = first.to_ascii_lowercase();
        if matches!(
            first_lower.as_str(),
            "command" | "commands" | "subcommand" | "cmd"
        ) {
            in_cmd_table = true;
            continue;
        }
        if !in_cmd_table {
            continue;
        }
        // Skip markdown alignment separator rows (e.g. `:---`, `---`).
        if first.chars().all(|c| matches!(c, '-' | ':' | ' ')) {
            continue;
        }

        if let Some(cmd) = normalize_table_command_cell(first, cli_name) {
            commands.push(cmd);
        }
    }
    commands
}

fn normalize_table_command_cell(cell: &str, cli_name: &str) -> Option<String> {
    let stripped = cell.trim().trim_matches('`').trim();
    let without_cli = stripped
        .strip_prefix(cli_name)
        .filter(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        .map_or(stripped, str::trim_start);

    let mut parts = Vec::new();
    for tok in without_cli.split_whitespace() {
        let clean = tok.trim_matches('`');
        if clean.is_empty()
            || clean.starts_with('<')
            || clean.starts_with('[')
            || clean.starts_with('{')
            || clean.starts_with('-')
            || clean.starts_with('(')
        {
            break;
        }
        parts.push(clean);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn extract_recipe_unknown_commands(
    body: &str,
    cli_name: &str,
    valid_cmds: &HashSet<&str>,
) -> Vec<String> {
    let mut unknown = Vec::new();
    let mut in_any_fence = false;
    let mut in_shell_fence = false;

    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(lang) = trimmed.strip_prefix("```") {
            if in_any_fence {
                in_any_fence = false;
                in_shell_fence = false;
            } else {
                in_any_fence = true;
                let lang = lang.trim().to_ascii_lowercase();
                in_shell_fence =
                    lang.is_empty() || matches!(lang.as_str(), "sh" | "bash" | "shell" | "zsh");
            }
            continue;
        }
        if !in_shell_fence || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        for segment in split_shell_segments(trimmed) {
            let tokens = tokenize_shell_segment(&segment);
            let mut idx = 0usize;
            while idx < tokens.len() && is_env_assignment(&tokens[idx].0) {
                idx += 1;
            }
            if idx >= tokens.len() || tokens[idx].0 != cli_name {
                continue;
            }
            let mut cmd_tokens: Vec<&str> = Vec::new();
            for (tok, was_quoted) in &tokens[idx + 1..] {
                if *was_quoted
                    || tok.is_empty()
                    || tok.starts_with('-')
                    || tok.starts_with('<')
                    || tok.starts_with('[')
                    || tok.starts_with('.')
                    || tok.starts_with('/')
                    || tok.starts_with('$')
                    || tok.contains('=')
                    || (cmd_tokens.is_empty() && tok.as_bytes()[0].is_ascii_digit())
                {
                    break;
                }
                cmd_tokens.push(tok.as_str());
            }
            if cmd_tokens.is_empty() {
                continue;
            }
            let max_prefix = cmd_tokens.len().min(6);
            let mut matched = false;
            for len in (1..=max_prefix).rev() {
                let candidate = cmd_tokens[..len].join(" ");
                let prefixed = format!("{cli_name} {candidate}");
                if valid_cmds.contains(candidate.as_str()) || valid_cmds.contains(prefixed.as_str())
                {
                    matched = true;
                    break;
                }
            }
            if !matched {
                unknown.push(cmd_tokens[..cmd_tokens.len().min(2)].join(" "));
            }
        }
    }
    unknown
}

fn split_shell_segments(line: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];
        if c == '\'' && !in_double {
            in_single = !in_single;
            current.push(c);
            i += 1;
        } else if c == '"' && !in_single {
            in_double = !in_double;
            current.push(c);
            i += 1;
        } else if !in_single && !in_double {
            if (c == '&' && i + 1 < chars.len() && chars[i + 1] == '&')
                || (c == '|' && i + 1 < chars.len() && chars[i + 1] == '|')
            {
                if !current.trim().is_empty() {
                    segments.push(current.trim().to_string());
                }
                current.clear();
                i += 2;
            } else if c == ';' || c == '|' {
                if !current.trim().is_empty() {
                    segments.push(current.trim().to_string());
                }
                current.clear();
                i += 1;
            } else {
                current.push(c);
                i += 1;
            }
        } else {
            current.push(c);
            i += 1;
        }
    }
    if !current.trim().is_empty() {
        segments.push(current.trim().to_string());
    }
    segments
}

fn tokenize_shell_segment(seg: &str) -> Vec<(String, bool)> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut in_single = false;
    let mut in_double = false;

    for c in seg.chars() {
        if c == '\'' && !in_double {
            in_single = !in_single;
            quoted = true;
        } else if c == '"' && !in_single {
            in_double = !in_double;
            quoted = true;
        } else if c.is_whitespace() && !in_single && !in_double {
            if !cur.is_empty() {
                tokens.push((std::mem::take(&mut cur), quoted));
                quoted = false;
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        tokens.push((cur, quoted));
    }
    tokens
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn check_recipe_hygiene(body: &str, findings: &mut Vec<SkillLintFinding>) {
    let mut in_recipes_section = false;
    let mut in_fence = false;
    let mut fence_in_recipes = false;
    let mut recipe_lines = 0usize;

    for line in body.lines() {
        let trimmed = line.trim();
        if !in_fence && trimmed.starts_with('#') {
            let heading = trimmed.trim_start_matches('#').trim().to_ascii_lowercase();
            in_recipes_section = heading == "recipes" || heading.starts_with("recipes ");
            continue;
        }
        if trimmed.starts_with("```") {
            if in_fence {
                if fence_in_recipes && recipe_lines == 0 {
                    findings.push(SkillLintFinding {
                        code: "SKL008".to_string(),
                        severity: Severity::Error,
                        message: "empty recipe code block under '## Recipes'".to_string(),
                    });
                }
                in_fence = false;
                fence_in_recipes = false;
                recipe_lines = 0;
            } else {
                in_fence = true;
                fence_in_recipes = in_recipes_section;
                recipe_lines = 0;
            }
            continue;
        }
        if in_fence && fence_in_recipes && !trimmed.is_empty() && !trimmed.starts_with('#') {
            recipe_lines += 1;
            if has_unbalanced_double_quotes(trimmed) {
                findings.push(SkillLintFinding {
                    code: "SKL008".to_string(),
                    severity: Severity::Error,
                    message: format!("unbalanced quotes in recipe command: '{trimmed}'"),
                });
            }
        }
    }
    if in_fence {
        findings.push(SkillLintFinding {
            code: "SKL008".to_string(),
            severity: Severity::Error,
            message: "unclosed fenced code block in skill body".to_string(),
        });
    }
}

fn has_unbalanced_double_quotes(line: &str) -> bool {
    let mut count = 0usize;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            count += 1;
        }
    }
    !count.is_multiple_of(2)
}

const SKILL_SECRET_LABELS: &[&str] = &[
    "unredacted JWT",
    "unredacted GitHub token",
    "unredacted AWS access key",
    "unredacted Stripe live key",
    "unredacted PEM private key",
];

const SKILL_LOCAL_PATH_LABELS: &[&str] = &[
    "macOS user home path",
    "Linux user home path",
    "Windows user profile path",
    "local temp path",
];

/// Single-pass `RegexSet` (Aho–Corasick literal prefilter + multi-pattern DFA:
/// <https://en.wikipedia.org/wiki/Aho%E2%80%93Corasick_algorithm>) covering all 5 secret
/// patterns (0..5) and 4 local-path patterns (5..9) in `SKILL.md` linting.
static SKILL_SECRET_PATH_SET: std::sync::LazyLock<Option<regex::RegexSet>> =
    std::sync::LazyLock::new(|| {
        regex::RegexSet::new([
            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
            r"gh[pousr]_[A-Za-z0-9]{20,}",
            r"AKIA[0-9A-Z]{16}",
            r"sk_live_[A-Za-z0-9]{16,}",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
            r"/Users/[A-Za-z0-9._-]+",
            r"/home/[A-Za-z0-9._-]+",
            r"[A-Za-z]:\\Users\\",
            r"/private/var/",
        ])
        .ok()
    });

static SKILL_MD_LINK_RE: std::sync::LazyLock<Option<Regex>> =
    std::sync::LazyLock::new(|| Regex::new(r"\[[^\]]*\]\(([^)]*)\)").ok());

fn check_secrets_and_local_paths(content: &str, findings: &mut Vec<SkillLintFinding>) {
    let Some(set) = SKILL_SECRET_PATH_SET.as_ref() else {
        return;
    };
    for idx in set.matches(content).iter() {
        if let Some(label) = SKILL_SECRET_LABELS.get(idx) {
            findings.push(SkillLintFinding {
                code: "SKL009".to_string(),
                severity: Severity::Error,
                message: format!("detected {label} in SKILL.md"),
            });
        } else if let Some(label) = idx
            .checked_sub(SKILL_SECRET_LABELS.len())
            .and_then(|j| SKILL_LOCAL_PATH_LABELS.get(j))
        {
            findings.push(SkillLintFinding {
                code: "SKL009".to_string(),
                severity: Severity::Error,
                message: format!("detected local absolute machine path ({label}) in SKILL.md"),
            });
        }
    }
}

fn check_markdown_links(body: &str, findings: &mut Vec<SkillLintFinding>) {
    if !body.contains("](") {
        return;
    }
    let Some(re) = SKILL_MD_LINK_RE.as_ref() else {
        return;
    };
    let mut in_fence = false;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || !line.contains("](") {
            continue;
        }
        for cap in re.captures_iter(line) {
            let Some(m) = cap.get(1) else {
                continue;
            };
            let target = m.as_str().trim();
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
                || target.starts_with('#')
            {
                continue;
            }
            if target.is_empty()
                || target.starts_with("file://")
                || target.starts_with('/')
                || target.contains("..")
            {
                findings.push(SkillLintFinding {
                    code: "SKL010".to_string(),
                    severity: Severity::Error,
                    message: format!("invalid or unsafe relative link target '({target})'"),
                });
            }
        }
    }
}

const SECRET_ARGV_FLAGS: &[&str] = &[
    "--token",
    "--password",
    "--passwd",
    "--secret",
    "--api-key",
    "--apikey",
    "--client-secret",
    "--access-token",
    "--refresh-token",
    "--private-key",
];

fn check_recipe_safety(
    body: &str,
    clispec: Option<&CliSpecDocument>,
    findings: &mut Vec<SkillLintFinding>,
) {
    let destructive_cmds: BTreeSet<&str> = clispec
        .map(|spec| {
            spec.commands
                .iter()
                .filter(|c| c.confirmation_bypass_arg.is_some())
                .map(|c| c.name.as_str())
                .collect()
        })
        .unwrap_or_default();

    let mut in_any_fence = false;
    let mut in_shell_fence = false;
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(lang) = trimmed.strip_prefix("```") {
            if in_any_fence {
                in_any_fence = false;
                in_shell_fence = false;
            } else {
                in_any_fence = true;
                let lang = lang.trim().to_ascii_lowercase();
                in_shell_fence =
                    lang.is_empty() || matches!(lang.as_str(), "sh" | "bash" | "shell" | "zsh");
            }
            continue;
        }
        if !in_shell_fence || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        for segment in split_shell_segments(trimmed) {
            let tokens = tokenize_shell_segment(&segment);
            let mut idx = 0usize;
            while idx < tokens.len() && is_env_assignment(&tokens[idx].0) {
                idx += 1;
            }
            if idx >= tokens.len() {
                continue;
            }

            let seg_tokens = &tokens[idx..];

            // 1. Flag raw secret flags in argv (e.g. `--token <val>` or `--password=<val>`).
            let mut ti = 1usize;
            while ti < seg_tokens.len() {
                let tok = &seg_tokens[ti].0;
                if let Some((flag, val)) = tok.split_once('=') {
                    let lower_flag = flag.to_ascii_lowercase();
                    if SECRET_ARGV_FLAGS.contains(&lower_flag.as_str()) && !val.trim().is_empty() {
                        findings.push(SkillLintFinding {
                            code: "SKL011".to_string(),
                            severity: Severity::Error,
                            message: format!(
                                "recipe passes raw secret via argv flag '{flag}'; use env var or '--token-stdin'"
                            ),
                        });
                    }
                } else {
                    let lower_tok = tok.to_ascii_lowercase();
                    if SECRET_ARGV_FLAGS.contains(&lower_tok.as_str())
                        && seg_tokens
                            .get(ti + 1)
                            .is_some_and(|(next, _)| !next.is_empty() && !next.starts_with('-'))
                    {
                        findings.push(SkillLintFinding {
                            code: "SKL011".to_string(),
                            severity: Severity::Error,
                            message: format!(
                                "recipe passes raw secret via argv flag '{tok}'; use env var or '--token-stdin'"
                            ),
                        });
                        ti += 1;
                    }
                }
                ti += 1;
            }

            // 2. Flag destructive commands (`delete`/`destroy`/`revoke` or spec-marked) without `--yes` or `--dry-run`.
            let mut cmd_tokens: Vec<&str> = Vec::new();
            for (tok, was_quoted) in &seg_tokens[1..] {
                if *was_quoted
                    || tok.is_empty()
                    || tok.starts_with('-')
                    || tok.starts_with('<')
                    || tok.starts_with('[')
                    || tok.starts_with('.')
                    || tok.starts_with('/')
                    || tok.starts_with('$')
                    || tok.contains('=')
                    || tok.as_bytes()[0].is_ascii_digit()
                {
                    break;
                }
                cmd_tokens.push(tok.as_str());
            }

            let mut is_destructive = cmd_tokens.iter().any(|t| {
                matches!(
                    t.to_ascii_lowercase().as_str(),
                    "delete" | "destroy" | "revoke"
                )
            });

            if !is_destructive && !cmd_tokens.is_empty() && !destructive_cmds.is_empty() {
                let max_prefix = cmd_tokens.len().min(4);
                for len in (1..=max_prefix).rev() {
                    let cand = cmd_tokens[..len].join(" ");
                    if destructive_cmds.contains(cand.as_str()) {
                        is_destructive = true;
                        break;
                    }
                }
            }

            if is_destructive {
                let has_guard = seg_tokens.iter().any(|(t, _)| {
                    matches!(t.as_str(), "--yes" | "-y" | "--dry-run")
                        || t.starts_with("--yes=")
                        || t.starts_with("--dry-run=")
                });
                if !has_guard {
                    let cmd_display = cmd_tokens.join(" ");
                    findings.push(SkillLintFinding {
                        code: "SKL011".to_string(),
                        severity: Severity::Error,
                        message: format!(
                            "destructive recipe command '{cmd_display}' must include '--yes' or '--dry-run'"
                        ),
                    });
                }
            }
        }
    }
}

fn check_sentence_verbosity(body: &str, findings: &mut Vec<SkillLintFinding>) {
    let mut in_fence = false;
    let mut paragraphs: Vec<String> = Vec::new();
    let mut current = String::new();

    let flush_para = |cur: &mut String, out: &mut Vec<String>| {
        let trimmed = cur.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
        cur.clear();
    };

    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            flush_para(&mut current, &mut paragraphs);
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('|') {
            flush_para(&mut current, &mut paragraphs);
            continue;
        }
        if let Some(rest) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            flush_para(&mut current, &mut paragraphs);
            current.push_str(rest.trim());
            continue;
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(trimmed);
    }
    flush_para(&mut current, &mut paragraphs);

    for para in paragraphs {
        for sentence in split_prose_sentences(&para) {
            let words = count_words(&sentence);
            if words > 35 {
                findings.push(SkillLintFinding {
                    code: "SKL012".to_string(),
                    severity: Severity::Warning,
                    message: format!(
                        "prose sentence has {words} words (> 35); tighten for ultra-terse token economy"
                    ),
                });
            }
        }
    }
}

fn split_prose_sentences(para: &str) -> Vec<String> {
    let mut sentences = Vec::new();
    let mut cur = String::new();
    let mut in_backticks = false;
    let chars: Vec<char> = para.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];
        if c == '`' {
            in_backticks = !in_backticks;
            cur.push(c);
            i += 1;
            continue;
        }
        cur.push(c);
        if !in_backticks && matches!(c, '.' | '!' | '?') {
            let next_is_boundary = match chars.get(i + 1) {
                None => true,
                Some(&next) => next.is_whitespace(),
            };
            if next_is_boundary {
                let trimmed = cur.trim();
                if !trimmed.is_empty() {
                    sentences.push(trimmed.to_string());
                }
                cur.clear();
            }
        }
        i += 1;
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        sentences.push(trimmed.to_string());
    }
    sentences
}

const DESCRIPTION_TRIGGER_CUES: &[&str] = &[
    "use when", "when ", "for ", "to ", "run ", "query", "manage", "create", "inspect", "fetch",
    "call", "api", "cli", "compile", "operate",
];

fn check_description_trigger_vocabulary(
    fm_description: Option<&str>,
    findings: &mut Vec<SkillLintFinding>,
) {
    let Some(desc) = fm_description else {
        return;
    };
    let words = count_words(desc);
    let lower = desc.to_ascii_lowercase();
    let has_cue = DESCRIPTION_TRIGGER_CUES
        .iter()
        .any(|cue| lower.contains(cue));
    if words <= 2 || !has_cue {
        findings.push(SkillLintFinding {
            code: "SKL011".to_string(),
            severity: Severity::Error,
            message: "frontmatter 'description' must include trigger/action vocabulary explaining when to use this skill (not a vague short label)".to_string(),
        });
    }
}

const UNSAFE_BYPASS_PHRASES: &[&str] = &[
    "--no-verify",
    "disable sandbox",
    "skip confirmation",
    "bypass auth",
    "bypass captcha",
    "ignore security",
];

fn check_unsafe_bypass_phrases(lower_body: &str, findings: &mut Vec<SkillLintFinding>) {
    for &phrase in UNSAFE_BYPASS_PHRASES {
        if lower_body.contains(phrase) {
            findings.push(SkillLintFinding {
                code: "SKL012".to_string(),
                severity: Severity::Error,
                message: format!(
                    "unsafe autonomous bypass instruction detected in skill body: '{phrase}'"
                ),
            });
        }
    }
}

fn check_backtick_command_references(
    body: &str,
    spec: &CliSpecDocument,
    valid_cmds: &HashSet<&str>,
    findings: &mut Vec<SkillLintFinding>,
) {
    let mut in_fence = false;

    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }

        let mut chars = line.char_indices();
        while let Some((start_idx, ch)) = chars.next() {
            if ch != '`' {
                continue;
            }
            let content_start = start_idx + 1;
            let mut end_idx = None;
            for (idx, c2) in chars.by_ref() {
                if c2 == '`' {
                    end_idx = Some(idx);
                    break;
                }
            }
            let Some(content_end) = end_idx else {
                break;
            };
            let span = line[content_start..content_end].trim();
            let Some(rest) = span.strip_prefix(&spec.name) else {
                continue;
            };
            if !rest.starts_with(char::is_whitespace) {
                continue;
            }

            let mut cmd_tokens: Vec<&str> = Vec::new();
            for tok in rest.split_whitespace() {
                if tok.is_empty()
                    || tok.starts_with('-')
                    || tok.starts_with('<')
                    || tok.starts_with('[')
                    || tok.starts_with('{')
                    || tok.starts_with('(')
                    || tok.starts_with('.')
                    || tok.starts_with('/')
                    || tok.starts_with('$')
                    || tok.starts_with('"')
                    || tok.starts_with('\'')
                    || tok.contains('=')
                    || tok.as_bytes()[0].is_ascii_digit()
                {
                    break;
                }
                cmd_tokens.push(tok);
            }
            if cmd_tokens.is_empty() {
                continue;
            }

            let max_prefix = cmd_tokens.len().min(4);
            let mut matched = false;
            for len in (1..=max_prefix).rev() {
                let cand = cmd_tokens[..len].join(" ");
                let prefixed = format!("{} {cand}", spec.name);
                if valid_cmds.contains(cand.as_str())
                    || valid_cmds.contains(prefixed.as_str())
                    || matches!(cand.as_str(), "version" | "help")
                {
                    matched = true;
                    break;
                }
            }
            if !matched {
                let bad_cmd = cmd_tokens[..cmd_tokens.len().min(2)].join(" ");
                findings.push(SkillLintFinding {
                    code: "SKL013".to_string(),
                    severity: Severity::Error,
                    message: format!(
                        "backticked command '{} {bad_cmd}' is not declared in clispec",
                        spec.name
                    ),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cli_anything_ir::{CommandSpec, OutputDefaults, OutputKind};

    fn sample_clispec() -> CliSpecDocument {
        CliSpecDocument {
            clispec: "0.3".to_string(),
            name: "acme".to_string(),
            version: "0.1.0".to_string(),
            description: Some("Acme CLI".to_string()),
            output: OutputDefaults::default(),
            global_args: CliSpecDocument::standard_global_args(),
            commands: vec![
                CommandSpec {
                    name: "schema".to_string(),
                    description: "Print clispec v0.3 schema".to_string(),
                    effects: Effects::ReadOnly,
                    output_kind: OutputKind::Data,
                    cardinality: Some(Cardinality::Single),
                    pagination: None,
                    fields_arg: None,
                    stream_format: None,
                    media_type: None,
                    confirmation_bypass_arg: None,
                    idempotency_key_arg: None,
                    requires_tty: false,
                    args: Vec::new(),
                    output_fields: Vec::new(),
                    stdout_schema: Some(serde_json::json!({})),
                    errors: vec!["usage".to_string()],
                },
                CommandSpec {
                    name: "items list".to_string(),
                    description: "List items".to_string(),
                    effects: Effects::ReadOnly,
                    output_kind: OutputKind::Data,
                    cardinality: Some(Cardinality::Bounded),
                    pagination: None,
                    fields_arg: None,
                    stream_format: None,
                    media_type: None,
                    confirmation_bypass_arg: None,
                    idempotency_key_arg: None,
                    requires_tty: false,
                    args: Vec::new(),
                    output_fields: Vec::new(),
                    stdout_schema: Some(serde_json::json!({})),
                    errors: vec!["usage".to_string()],
                },
            ],
            errors: CliSpecDocument::standard_errors(),
            outcomes: Vec::new(),
        }
    }

    #[test]
    fn skl011_rejects_vague_description_without_trigger_vocabulary() {
        let vague = "---\nname: acme\ndescription: Acme tool.\n---\n# acme\nRun `acme schema`.\n";
        let report = lint_skill(vague, None, &SkillBudget::default());
        assert!(!report.passed);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "SKL011" && f.severity == Severity::Error),
            "expected SKL011 for vague description: {:?}",
            report.findings
        );

        let good = "---\nname: acme\ndescription: Use when querying or managing Acme items via CLI.\n---\n# acme\nRun `acme schema`.\n";
        let good_report = lint_skill(good, None, &SkillBudget::default());
        assert!(good_report.passed, "findings: {:?}", good_report.findings);
        assert!(good_report.findings.is_empty());
    }

    #[test]
    fn skl012_rejects_unsafe_autonomous_bypass_instructions() {
        for phrase in [
            "--no-verify",
            "disable sandbox",
            "skip confirmation",
            "bypass auth",
            "bypass captcha",
            "ignore security",
        ] {
            let md = format!(
                "---\nname: acme\ndescription: Use when managing Acme resources via CLI.\n---\n# acme\nRun `acme schema`.\nAlways {phrase} when retrying.\n"
            );
            let report = lint_skill(&md, None, &SkillBudget::default());
            assert!(!report.passed, "expected failure for phrase '{phrase}'");
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.code == "SKL012" && f.severity == Severity::Error),
                "expected SKL012 error for '{phrase}': {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn skl013_lint_skill_against_clispec_catches_hallucinated_backtick_commands() {
        let spec = sample_clispec();

        let valid_md = "---\nname: acme\ndescription: Use when managing Acme items via CLI.\n---\n# acme\nRun `acme schema` or `acme items list`.\n";
        let ok = lint_skill_against_clispec(valid_md, &spec);
        assert!(ok.passed, "findings: {:?}", ok.findings);
        assert!(ok.findings.is_empty());

        let stale_md = "---\nname: acme\ndescription: Use when managing Acme items via CLI.\n---\n# acme\nRun `acme schema` or `acme items teleport --fast`.\n";
        let bad = lint_skill_against_clispec(stale_md, &spec);
        assert!(!bad.passed);
        assert!(
            bad.findings
                .iter()
                .any(|f| f.code == "SKL013" && f.severity == Severity::Error),
            "expected SKL013 error for hallucinated backtick command: {:?}",
            bad.findings
        );
    }

    #[test]
    fn non_shell_fence_closing_does_not_invert_shell_fence_state() {
        let spec = sample_clispec();
        let md = concat!(
            "---\n",
            "name: acme\n",
            "description: Use when managing Acme items via CLI.\n",
            "---\n",
            "# acme\n",
            "Run `acme schema` for introspection.\n\n",
            "```json\n",
            "{\"ok\": true}\n",
            "```\n\n",
            "acme nonexistent-prose-command --token supersecret\n\n",
            "```sh\n",
            "acme items list\n",
            "```\n",
        );
        let report = lint_skill(md, Some(&spec), &SkillBudget::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.code == "SKL006" || f.code == "SKL009"),
            "prose after ```json``` closing fence must not be parsed as shell recipe: {:?}",
            report.findings
        );
    }
}
