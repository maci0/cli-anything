use crate::skill::env_var_prefix;
use cli_anything_ir::{
    ArgSpec, AuthFlow, Cardinality, CliSpecDocument, CommandSpec, Effects, EndpointSpec, FieldType,
    GlobalArg, OutputField, OutputKind, PaginationStyle, ParamLocation, ParamSpec, TargetSpec,
    clispec::FieldItems,
};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const RESERVED_GLOBAL_FLAGS: &[&str] = &[
    "output",
    "json",
    "quiet",
    "no-input",
    "read-only",
    "max-bytes",
    "record-har",
    "plain",
    "no-color",
    "images",
    "kitty-images",
    "cookie-jar",
    "help",
    "version",
];

/// Returns all active authentication flows in deterministic order: primary first,
/// followed by deduplicated non-`None` alternatives.
fn all_auth_flows(target: &TargetSpec) -> Vec<&AuthFlow> {
    let mut flows: Vec<&AuthFlow> = Vec::new();
    if !matches!(target.auth, AuthFlow::None) {
        flows.push(&target.auth);
    }
    for alt in &target.auth_alternatives {
        if !matches!(alt, AuthFlow::None) && !flows.contains(&alt) {
            flows.push(alt);
        }
    }
    flows
}

fn auth_scheme_name(auth: &AuthFlow) -> &'static str {
    match auth {
        AuthFlow::None => "none",
        AuthFlow::ApiKey { .. } => "api_key",
        AuthFlow::BearerToken { .. } => "bearer_token",
        AuthFlow::BasicAuth { .. } => "basic_auth",
        AuthFlow::OAuth2Pkce { .. } => "oauth2_pkce",
        AuthFlow::OAuth2DeviceCode { .. } => "oauth2_device_code",
        AuthFlow::BrowserSession { .. } => "browser_session",
        AuthFlow::PasswordLogin { .. } => "password_login",
        AuthFlow::MutualTls { .. } => "mutual_tls",
        AuthFlow::HmacSigning { .. } => "hmac_signing",
    }
}

/// Enriches a [`CliSpecDocument`] with codegen-provided built-in flags (`--max-bytes`,
/// `--record-har`), embedded MCP stdio command (`mcp-serve`), and auth lifecycle commands
/// (`auth login`, `auth logout`, `auth profiles`) while keeping 100/100 `clispec` v0.3 conformance.
pub fn enrich_clispec(target: &TargetSpec, base: &CliSpecDocument) -> CliSpecDocument {
    let mut spec = base.clone();
    enrich_clispec_in_place(target, &mut spec);
    spec
}

/// In-place variant of [`enrich_clispec`] avoiding a full [`CliSpecDocument`] deep clone.
pub fn enrich_clispec_in_place(target: &TargetSpec, spec: &mut CliSpecDocument) {
    if !spec.global_args.iter().any(|g| g.name == "--max-bytes") {
        spec.global_args.push(GlobalArg {
            name: "--max-bytes".to_string(),
            short: None,
            arg_type: "integer".to_string(),
            enum_values: Vec::new(),
            default: Some(serde_json::json!(65536)),
            description: "Maximum bytes for structured JSON output before spilling to a temp file"
                .to_string(),
        });
    }
    if !spec.global_args.iter().any(|g| g.name == "--record-har") {
        spec.global_args.push(GlobalArg {
            name: "--record-har".to_string(),
            short: None,
            arg_type: "string".to_string(),
            enum_values: Vec::new(),
            default: None,
            description: "Record redacted HTTP request/response exchanges to a HAR 1.2 file"
                .to_string(),
        });
    }
    if !spec.global_args.iter().any(|g| g.name == "--plain") {
        spec.global_args.push(GlobalArg {
            name: "--plain".to_string(),
            short: None,
            arg_type: "boolean".to_string(),
            enum_values: Vec::new(),
            default: Some(serde_json::json!(false)),
            description: "Linear plain-text output without tables or ANSI escapes".to_string(),
        });
    }
    if !spec.global_args.iter().any(|g| g.name == "--no-color") {
        spec.global_args.push(GlobalArg {
            name: "--no-color".to_string(),
            short: None,
            arg_type: "boolean".to_string(),
            enum_values: Vec::new(),
            default: Some(serde_json::json!(false)),
            description: "Disable ANSI color and table formatting; also honored via NO_COLOR"
                .to_string(),
        });
    }
    if !spec.global_args.iter().any(|g| g.name == "--images") {
        spec.global_args.push(GlobalArg {
            name: "--images".to_string(),
            short: None,
            arg_type: "string".to_string(),
            enum_values: vec!["off".to_string(), "kitty".to_string()],
            default: Some(serde_json::json!("off")),
            description: "Listing photo rendering; kitty emits Kitty graphics only when requested"
                .to_string(),
        });
    }
    if !spec.global_args.iter().any(|g| g.name == "--kitty-images") {
        spec.global_args.push(GlobalArg {
            name: "--kitty-images".to_string(),
            short: None,
            arg_type: "boolean".to_string(),
            enum_values: Vec::new(),
            default: Some(serde_json::json!(false)),
            description: "Alias for --images kitty; never implied by TTY, JSON, or plain modes"
                .to_string(),
        });
    }
    if !spec.global_args.iter().any(|g| g.name == "--cookie-jar") {
        spec.global_args.push(GlobalArg {
            name: "--cookie-jar".to_string(),
            short: None,
            arg_type: "string".to_string(),
            enum_values: Vec::new(),
            default: None,
            description:
                "Path to a Netscape cookies.txt or session config; cookie values stay off argv"
                    .to_string(),
        });
    }

    if !spec.commands.iter().any(|c| c.name == "mcp-serve") {
        spec.commands.push(CommandSpec {
            name: "mcp-serve".to_string(),
            description: "Run embedded MCP JSON-RPC 2.0 server over stdio".to_string(),
            effects: Effects::ReadOnly,
            output_kind: OutputKind::Stream,
            cardinality: None,
            pagination: None,
            fields_arg: None,
            stream_format: Some("jsonrpc".to_string()),
            media_type: None,
            confirmation_bypass_arg: None,
            idempotency_key_arg: None,
            requires_tty: false,
            args: vec![ArgSpec {
                name: "--families".to_string(),
                short: None,
                arg_type: "string".to_string(),
                required: false,
                default: None,
                description: Some(
                    "Optional comma-separated command families to expose via MCP".to_string(),
                ),
            }],
            output_fields: Vec::new(),
            stdout_schema: None,
            errors: vec!["usage".to_string(), "internal".to_string()],
        });
    }

    if !all_auth_flows(target).is_empty() {
        let password_login = all_auth_flows(target)
            .iter()
            .any(|a| matches!(a, AuthFlow::PasswordLogin { .. }));
        if !spec.commands.iter().any(|c| c.name == "auth status") {
            spec.commands.push(CommandSpec {
                name: "auth status".to_string(),
                description: "Check active profile authentication state".to_string(),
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
                output_fields: vec![
                    OutputField {
                        name: "authenticated".to_string(),
                        field_type: FieldType::Boolean,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: None,
                        fields: None,
                    },
                    OutputField {
                        name: "profile".to_string(),
                        field_type: FieldType::String,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: None,
                        fields: None,
                    },
                ],
                stdout_schema: None,
                errors: vec!["auth".to_string()],
            });
        }
        if !spec.commands.iter().any(|c| c.name == "auth login") {
            spec.commands.push(CommandSpec {
                name: "auth login".to_string(),
                description: if password_login {
                    "Log in with username and password and store the session".to_string()
                } else {
                    "Store credentials securely via --token-stdin or env var".to_string()
                },
                effects: Effects::Idempotent,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                fields_arg: None,
                stream_format: None,
                media_type: None,
                confirmation_bypass_arg: None,
                idempotency_key_arg: None,
                requires_tty: false,
                args: vec![
                    ArgSpec {
                        name: if password_login { "--password-stdin" } else { "--token-stdin" }.to_string(),
                        short: None,
                        arg_type: "boolean".to_string(),
                        required: false,
                        default: Some(serde_json::json!(false)),
                        description: Some(
                            if password_login {
                                "Read the password from the first line of stdin (never pass secrets in argv)"
                            } else {
                                "Read credential token from stdin (never pass secrets in argv)"
                            }
                            .to_string(),
                        ),
                    },
                    ArgSpec {
                        name: "--profile".to_string(),
                        short: None,
                        arg_type: "string".to_string(),
                        required: false,
                        default: Some(serde_json::json!("default")),
                        description: Some("Profile name to save credentials under".to_string()),
                    },
                ],
                output_fields: vec![
                    OutputField {
                        name: "authenticated".to_string(),
                        field_type: FieldType::Boolean,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: None,
                        fields: None,
                    },
                    OutputField {
                        name: "profile".to_string(),
                        field_type: FieldType::String,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: None,
                        fields: None,
                    },
                    OutputField {
                        name: "auth_kind".to_string(),
                        field_type: FieldType::String,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: None,
                        fields: None,
                    },
                ],
                stdout_schema: None,
                errors: vec!["usage".to_string(), "internal".to_string()],
            });
        }
        if password_login
            && let Some(login) = spec.commands.iter_mut().find(|c| c.name == "auth login")
            && !login.args.iter().any(|a| a.name == "--username")
        {
            login.args.insert(
                0,
                ArgSpec {
                    name: "--username".to_string(),
                    short: None,
                    arg_type: "string".to_string(),
                    required: false,
                    default: None,
                    description: Some("Account username or email".to_string()),
                },
            );
        }
        if !spec.commands.iter().any(|c| c.name == "auth logout") {
            spec.commands.push(CommandSpec {
                name: "auth logout".to_string(),
                description: "Remove stored credentials for a profile".to_string(),
                effects: Effects::Idempotent,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                fields_arg: None,
                stream_format: None,
                media_type: None,
                confirmation_bypass_arg: None,
                idempotency_key_arg: None,
                requires_tty: false,
                args: vec![ArgSpec {
                    name: "--profile".to_string(),
                    short: None,
                    arg_type: "string".to_string(),
                    required: false,
                    default: Some(serde_json::json!("default")),
                    description: Some("Profile name to remove".to_string()),
                }],
                output_fields: vec![
                    OutputField {
                        name: "logged_out".to_string(),
                        field_type: FieldType::Boolean,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: None,
                        fields: None,
                    },
                    OutputField {
                        name: "profile".to_string(),
                        field_type: FieldType::String,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: None,
                        fields: None,
                    },
                ],
                stdout_schema: None,
                errors: vec!["internal".to_string()],
            });
        }
        if !spec.commands.iter().any(|c| c.name == "auth profiles") {
            spec.commands.push(CommandSpec {
                name: "auth profiles".to_string(),
                description: "List stored authentication profiles".to_string(),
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
                output_fields: vec![
                    OutputField {
                        name: "active_profile".to_string(),
                        field_type: FieldType::String,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: None,
                        fields: None,
                    },
                    OutputField {
                        name: "profiles".to_string(),
                        field_type: FieldType::Array,
                        nullable: false,
                        enum_values: Vec::new(),
                        items: Some(Box::new(FieldItems {
                            field_type: FieldType::String,
                            fields: None,
                        })),
                        fields: None,
                    },
                ],
                stdout_schema: None,
                errors: vec!["internal".to_string()],
            });
        }
    }
}

/// Sanitizes a CLI name into a valid Cargo package & binary name.
pub(crate) fn sanitize_crate_name(raw: &str) -> String {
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
    } else if trimmed.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        format!("cli-{trimmed}")
    } else {
        trimmed
    }
}

/// Renders a standalone `generated/Cargo.toml` (Edition 2024, `[workspace]`, `unsafe_code = "forbid"`).
pub(crate) fn render_generated_cargo_toml(target: &TargetSpec) -> String {
    let pkg_name = sanitize_crate_name(&target.cli_name);
    let version = if target.version.trim().is_empty() {
        "0.1.0"
    } else {
        target.version.trim()
    };
    let desc = escape_toml_string(&target.description);
    let mut extra_deps = String::new();
    if needs_secret_input(target) {
        extra_deps.push_str("md5 = \"0.8\"\nrpassword = \"7\"\n");
    }

    format!(
        r#"[package]
name = "{pkg_name}"
version = "{version}"
edition = "2024"
description = "{desc}"

[workspace]

[dependencies]
clap = {{ version = "4", features = ["derive"] }}
rustls = {{ version = "0.23", default-features = false, features = ["aws_lc_rs", "std", "tls12"] }}
flate2 = "1"
rustls-native-certs = "0.8"
serde_json = {{ version = "1", features = ["preserve_order", "float_roundtrip"] }}
jpeg-decoder = "0.3"
image-webp = "0.2"
{extra_deps}
[lints.rust]
unsafe_code = "forbid"

[lints.clippy]
all = {{ level = "warn", priority = -1 }}
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
unimplemented = "deny"
todo = "deny"
"#
    )
}

/// `true` when the generated CLI reads passwords or tokens from stdin or a TTY prompt.
fn needs_secret_input(target: &TargetSpec) -> bool {
    all_auth_flows(target)
        .iter()
        .any(|a| matches!(a, AuthFlow::PasswordLogin { .. }))
        || target
            .endpoints
            .iter()
            .flat_map(|e| &e.params)
            .any(is_secret_param)
}

fn is_secret_param(p: &ParamSpec) -> bool {
    matches!(p.param_type.as_str(), "secret" | "secret_md5")
}

#[derive(Debug, Default)]
struct CmdNode<'a> {
    leaf: Option<&'a EndpointSpec>,
    children: BTreeMap<&'a str, CmdNode<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RustArgType {
    StringReq,
    StringOpt,
    I64Req,
    I64Opt,
    F64Req,
    F64Opt,
    BoolReq,
    BoolOpt,
    BoolFlag,
}

#[derive(Debug, Clone)]
enum BindingKind<'a> {
    Param {
        wire_name: Cow<'a, str>,
        location: ParamLocation,
    },
    /// Boolean flag whose value is read from stdin or a prompt and written to every
    /// `(body field, send as MD5)` target.
    Secret {
        targets: Vec<(&'a str, bool)>,
        required: bool,
    },
    Fields,
    DryRun,
    Yes,
    IdempotencyKey,
}

#[derive(Debug, Clone)]
struct FieldBinding<'a> {
    field_ident: std::ops::Range<usize>,
    clap_long: Option<Cow<'a, str>>,
    rust_type: RustArgType,
    help: Cow<'a, str>,
    /// [`ParamSpec::param_type`] of an endpoint parameter; empty for built-in flags.
    param_type: &'a str,
    default: Option<&'a serde_json::Value>,
    kind: BindingKind<'a>,
}

#[cfg(test)]
#[derive(Debug, Clone)]
struct EndpointPlan<'a> {
    #[allow(dead_code)]
    ep: &'a EndpointSpec,
    #[allow(dead_code)]
    id: usize,
    bindings: Vec<FieldBinding<'a>>,
    ident_buf: String,
}

/// Renders a complete, standalone, compilable `clig` + `clispec` v0.3 Rust CLI binary (`src/main.rs`).
#[cfg(test)]
pub(crate) fn render_generated_main_rs(target: &TargetSpec, spec: &CliSpecDocument) -> String {
    let enriched_spec = enrich_clispec(target, spec);
    let spec_json =
        serde_json::to_string_pretty(&enriched_spec).unwrap_or_else(|_| "{}".to_string());
    let mut head = render_generated_main_rs_head_with_json(target, &spec_json);
    head.push_str(GENERATED_RUNTIME_RS);
    head
}

/// Renders the dynamic head of `src/main.rs` (everything preceding `GENERATED_RUNTIME_RS`),
/// reusing an already-enriched and serialized `clispec.v0.3.json` string.
pub(crate) fn render_generated_main_rs_head_with_json(
    target: &TargetSpec,
    spec_json: &str,
) -> String {
    let cli_name = &target.cli_name;
    let version = if target.version.trim().is_empty() {
        "0.1.0"
    } else {
        target.version.trim()
    };
    let env_prefix = env_var_prefix(cli_name);
    let auth_flows = all_auth_flows(target);
    let has_auth = !auth_flows.is_empty();

    let raw_spec_lit = RawRustStrLit(spec_json);

    // Build command trie for discovered endpoints (skipping built-in collisions).
    let mut root_trie: BTreeMap<&str, CmdNode<'_>> = BTreeMap::new();
    let mut auth_extra: BTreeMap<&str, CmdNode<'_>> = BTreeMap::new();
    let mut seen_paths: std::collections::HashSet<Cow<'_, str>> =
        std::collections::HashSet::with_capacity(target.endpoints.len());

    let mut tokens: Vec<&str> = Vec::with_capacity(4);
    for ep in &target.endpoints {
        tokens.clear();
        tokens.extend(ep.command_path.split_whitespace());
        if tokens.is_empty() {
            continue;
        }
        let canonical: Cow<'_, str> = if ep.command_path.trim() == ep.command_path
            && !ep.command_path.contains("  ")
            && !ep.command_path.contains('\t')
            && !ep.command_path.contains('\n')
        {
            Cow::Borrowed(ep.command_path.as_str())
        } else {
            Cow::Owned(tokens.join(" "))
        };
        if !seen_paths.insert(canonical) {
            continue;
        }
        if matches!(
            tokens[0],
            "schema" | "doctor" | "version" | "completions" | "mcp-serve"
        ) {
            continue;
        }
        if has_auth && tokens[0] == "auth" {
            if tokens.len() >= 2 && !matches!(tokens[1], "status" | "login" | "logout" | "profiles")
            {
                insert_trie(&mut auth_extra, &tokens[1..], ep);
            }
            continue;
        }
        insert_trie(&mut root_trie, &tokens, ep);
    }

    // Collect command names for shell completions.
    let mut completion_cmds: Vec<&str> = Vec::with_capacity(6 + root_trie.len());
    completion_cmds.extend(["schema", "doctor", "version", "completions", "mcp-serve"]);
    if has_auth {
        completion_cmds.push("auth");
    }
    for &top in root_trie.keys() {
        if !completion_cmds.contains(&top) {
            completion_cmds.push(top);
        }
    }

    // Generate subcommand enums, arg structs, dispatch arms, and endpoint handlers.
    let ep_count = target.endpoints.len();
    let mut extra_enums = String::with_capacity(1024 + ep_count * 128);
    let mut arg_structs = String::with_capacity(ep_count * 512);
    let mut handler_fns = String::with_capacity(ep_count * 3584);
    let mut root_variants = String::with_capacity(ep_count * 128);
    let mut root_match_arms = String::with_capacity(ep_count * 96);
    let mut type_counter = 0usize;
    let read_only_hint_lit = rust_str_lit(&format!(
        "Remove --read-only or unset {env_prefix}_READ_ONLY to allow mutations"
    ));
    let mut bindings_buf: Vec<FieldBinding<'_>> = Vec::with_capacity(16);
    let mut ident_buf = String::with_capacity(256);
    let mut variant_buf = String::with_capacity(512);
    let mut used_variants_stack: Vec<std::ops::Range<usize>> = Vec::with_capacity(64);

    let password_flow = auth_flows
        .iter()
        .copied()
        .find(|a| matches!(a, AuthFlow::PasswordLogin { .. }));

    // Built-in Auth enum (when target.auth != None)
    if has_auth {
        let mut auth_variants = String::with_capacity(1024);
        let mut auth_arms = String::with_capacity(512);
        auth_variants.push_str(
            "    /// Check active profile authentication state\n    #[command(name = \"status\")]\n    Status {\n        /// Profile name to inspect\n        #[arg(long = \"profile\")]\n        profile: Option<String>,\n    },\n",
        );
        auth_arms.push_str(
            "        AuthCommands::Status { profile } => handle_auth_status(profile.as_deref()),\n",
        );

        if password_flow.is_some() {
            auth_variants.push_str(
                "    /// Log in with username and password and store the session\n    #[command(name = \"login\")]\n    Login {\n        /// Account username or email (default: username environment variable, then prompt)\n        #[arg(long = \"username\")]\n        username: Option<String>,\n        /// Read the password from the first line of stdin (never pass secrets in argv)\n        #[arg(long = \"password-stdin\")]\n        password_stdin: bool,\n        /// Profile name to save the session under\n        #[arg(long = \"profile\", default_value = \"default\")]\n        profile: String,\n    },\n",
            );
            auth_arms.push_str(
                "        AuthCommands::Login { username, password_stdin, profile } => handle_password_login(username, password_stdin, &profile, global),\n",
            );
        } else {
            auth_variants.push_str(
            "    /// Store credentials securely via --token-stdin or environment variable\n    #[command(name = \"login\")]\n    Login {\n        /// Read credential token from stdin (never pass secrets in argv)\n        #[arg(long = \"token-stdin\")]\n        token_stdin: bool,\n        /// Profile name to save credentials under\n        #[arg(long = \"profile\", default_value = \"default\")]\n        profile: String,\n    },\n",
        );
            auth_arms.push_str(
            "        AuthCommands::Login { token_stdin, profile } => handle_auth_login(token_stdin, &profile),\n",
        );
        }

        auth_variants.push_str(
            "    /// Remove stored credentials for a profile\n    #[command(name = \"logout\")]\n    Logout {\n        /// Profile name to remove\n        #[arg(long = \"profile\", default_value = \"default\")]\n        profile: String,\n    },\n",
        );
        auth_arms.push_str(
            "        AuthCommands::Logout { profile } => handle_auth_logout(&profile),\n",
        );

        auth_variants.push_str(
            "    /// List stored authentication profiles\n    #[command(name = \"profiles\")]\n    Profiles,\n",
        );
        auth_arms.push_str("        AuthCommands::Profiles => handle_auth_profiles(),\n");

        emit_trie_level(
            "AuthCommands",
            &auth_extra,
            &mut type_counter,
            &mut extra_enums,
            &mut arg_structs,
            &mut handler_fns,
            &mut auth_variants,
            &mut auth_arms,
            &read_only_hint_lit,
            &["Status", "Login", "Logout", "Profiles"],
            &mut bindings_buf,
            &mut ident_buf,
            &mut variant_buf,
            &mut used_variants_stack,
        );

        let _ = write!(
            extra_enums,
            "#[derive(Debug, Subcommand)]\nenum AuthCommands {{\n{auth_variants}}}\n\nfn dispatch_auth(cmd: AuthCommands, global: &GlobalOpts) -> Result<runtime::CommandOutput, runtime::CliError> {{\n    let _ = global;\n    match cmd {{\n{auth_arms}    }}\n}}\n\n"
        );
    }

    emit_trie_level(
        "Commands",
        &root_trie,
        &mut type_counter,
        &mut extra_enums,
        &mut arg_structs,
        &mut handler_fns,
        &mut root_variants,
        &mut root_match_arms,
        &read_only_hint_lit,
        &[
            "Schema",
            "Doctor",
            "Version",
            "Completions",
            "McpServe",
            "Auth",
        ],
        &mut bindings_buf,
        &mut ident_buf,
        &mut variant_buf,
        &mut used_variants_stack,
    );

    let auth_variant_decl = if has_auth {
        "    /// Manage authentication profiles and inspect readiness\n    #[command(name = \"auth\")]\n    Auth {\n        #[command(subcommand)]\n        command: AuthCommands,\n    },\n"
    } else {
        ""
    };
    let auth_dispatch_arm = if has_auth {
        "        Commands::Auth { command } => dispatch_auth(command, global),\n"
    } else {
        ""
    };

    let primary_flow = auth_flows.first().copied().unwrap_or(&AuthFlow::None);
    let alt_flows: &[&AuthFlow] = if auth_flows.len() > 1 {
        &auth_flows[1..]
    } else {
        &[]
    };
    let auth_check_body = render_auth_check_fn(primary_flow, alt_flows, &env_prefix);
    let mut auth_apply_body = render_auth_apply_fn(primary_flow, alt_flows, &env_prefix);
    if let Some(flow) = password_flow {
        auth_apply_body.push_str(&render_password_login_fn(flow, &env_prefix));
    }
    if needs_secret_input(target) {
        auth_apply_body.push_str(SECRETS_MODULE);
    }
    let primary_auth_env = primary_auth_env_var(primary_flow, &env_prefix);
    let primary_auth_scheme = auth_scheme_name(primary_flow);
    let completion_slice = completion_cmds
        .iter()
        .map(|s| rust_str_lit(s))
        .collect::<Vec<_>>()
        .join(", ");

    let mut redact_auth_headers: Vec<String> = Vec::new();
    let mut redact_auth_query_params: Vec<String> = Vec::new();
    let mut oauth_authorize_url = String::new();
    let mut oauth_token_url = String::new();
    let mut oauth_scopes: Vec<String> = Vec::new();
    let mut auth_refresh_url = String::new();
    let mut mtls_cert_env = String::new();
    let mut mtls_key_env = String::new();
    let mut hmac_algorithm = String::new();
    let mut hmac_signed_headers: Vec<String> = Vec::new();

    let push_unique = |list: &mut Vec<String>, item: String| {
        if !item.is_empty()
            && !list
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&item))
        {
            list.push(item);
        }
    };

    for flow in &auth_flows {
        match flow {
            AuthFlow::ApiKey {
                placement: ParamLocation::Header,
                name,
                ..
            } => {
                push_unique(&mut redact_auth_headers, name.clone());
            }
            AuthFlow::ApiKey {
                placement: ParamLocation::Query,
                name,
                ..
            } => {
                push_unique(&mut redact_auth_query_params, name.clone());
            }
            AuthFlow::BrowserSession {
                csrf_header: Some(csrf),
                ..
            } => {
                push_unique(&mut redact_auth_headers, csrf.clone());
            }
            AuthFlow::BearerToken {
                refresh_url: Some(refresh),
                ..
            } => {
                if auth_refresh_url.is_empty() {
                    auth_refresh_url = refresh.clone();
                }
            }
            AuthFlow::OAuth2Pkce {
                authorize_url,
                token_url,
                scopes,
            } => {
                if oauth_authorize_url.is_empty() {
                    oauth_authorize_url = authorize_url.clone();
                }
                if oauth_token_url.is_empty() {
                    oauth_token_url = token_url.clone();
                }
                if oauth_scopes.is_empty() {
                    oauth_scopes = scopes.clone();
                }
            }
            AuthFlow::OAuth2DeviceCode {
                device_code_url,
                token_url,
                scopes,
            } => {
                if oauth_authorize_url.is_empty() {
                    oauth_authorize_url = device_code_url.clone();
                }
                if oauth_token_url.is_empty() {
                    oauth_token_url = token_url.clone();
                }
                if oauth_scopes.is_empty() {
                    oauth_scopes = scopes.clone();
                }
            }
            AuthFlow::MutualTls {
                cert_env_var,
                key_env_var,
            } => {
                if mtls_cert_env.is_empty() {
                    mtls_cert_env = sanitize_env_var(cert_env_var);
                }
                if mtls_key_env.is_empty() {
                    mtls_key_env = sanitize_env_var(key_env_var);
                }
                push_unique(&mut redact_auth_headers, "X-Mutual-Tls-Cert".to_string());
                push_unique(&mut redact_auth_headers, "X-Mutual-Tls-Key".to_string());
            }
            AuthFlow::HmacSigning {
                algorithm,
                signed_headers,
            } => {
                if hmac_algorithm.is_empty() {
                    hmac_algorithm = algorithm.clone();
                }
                if hmac_signed_headers.is_empty() {
                    hmac_signed_headers = signed_headers.clone();
                }
                push_unique(&mut redact_auth_headers, "Authorization".to_string());
                push_unique(&mut redact_auth_headers, "X-Amz-Security-Token".to_string());
                push_unique(&mut redact_auth_headers, "X-Signature".to_string());
            }
            _ => {}
        }
    }

    let redact_headers_slice = redact_auth_headers
        .iter()
        .map(|s| rust_str_lit(s))
        .collect::<Vec<_>>()
        .join(", ");
    let redact_query_slice = redact_auth_query_params
        .iter()
        .map(|s| rust_str_lit(s))
        .collect::<Vec<_>>()
        .join(", ");
    let oauth_authorize_url_lit = rust_str_lit(&oauth_authorize_url);
    let oauth_token_url_lit = rust_str_lit(&oauth_token_url);
    let oauth_scopes_slice = oauth_scopes
        .iter()
        .map(|s| rust_str_lit(s))
        .collect::<Vec<_>>()
        .join(", ");
    let auth_refresh_url_lit = rust_str_lit(&auth_refresh_url);
    let mtls_cert_env_lit = rust_str_lit(&mtls_cert_env);
    let mtls_key_env_lit = rust_str_lit(&mtls_key_env);
    let hmac_algorithm_lit = rust_str_lit(&hmac_algorithm);
    let hmac_signed_headers_slice = hmac_signed_headers
        .iter()
        .map(|s| rust_str_lit(s))
        .collect::<Vec<_>>()
        .join(", ");

    let cli_name_lit = rust_str_lit(cli_name);
    let version_lit = rust_str_lit(version);
    let desc_lit = rust_str_lit(&target.description);
    let base_url_lit = rust_str_lit(&target.base_url);
    let base_url_env_lit = rust_str_lit(&format!("{env_prefix}_BASE_URL"));
    let read_only_env_lit = rust_str_lit(&format!("{env_prefix}_READ_ONLY"));
    let record_har_env_lit = rust_str_lit(&format!("{env_prefix}_RECORD_HAR"));
    let cookie_env_lit = rust_str_lit(&format!("{env_prefix}_COOKIE"));
    let cookie_jar_env_lit = rust_str_lit(&format!("{env_prefix}_COOKIE_JAR"));
    let test_clock_env_lit = rust_str_lit(&format!("{env_prefix}_TEST_CLOCK"));
    let test_rng_seed_env_lit = rust_str_lit(&format!("{env_prefix}_TEST_RNG_SEED"));
    let primary_auth_env_lit = rust_str_lit(&primary_auth_env);
    let primary_auth_scheme_lit = rust_str_lit(primary_auth_scheme);
    let after_help_lit = rust_str_lit(&format!(
        "Run `{cli_name} schema` for machine-readable clispec v0.3 contract (offline, zero auth)."
    ));

    let mut out = String::with_capacity(
        spec_json.len()
            + extra_enums.len()
            + arg_structs.len()
            + handler_fns.len()
            + root_variants.len()
            + root_match_arms.len()
            + auth_check_body.len()
            + auth_apply_body.len()
            + 20_480,
    );
    let _ = write!(
        out,
        r##"#![forbid(unsafe_code)]

use clap::{{Parser, Subcommand}};
use serde_json::{{Value, json}};
use std::io::{{IsTerminal, Read}};

const CLI_NAME: &str = {cli_name_lit};
const CLI_VERSION: &str = {version_lit};
const DEFAULT_BASE_URL: &str = {base_url_lit};
const BASE_URL_ENV: &str = {base_url_env_lit};
const READ_ONLY_ENV: &str = {read_only_env_lit};
const RECORD_HAR_ENV: &str = {record_har_env_lit};
const COOKIE_ENV: &str = {cookie_env_lit};
const COOKIE_JAR_ENV: &str = {cookie_jar_env_lit};
const TEST_CLOCK_ENV: &str = {test_clock_env_lit};
const TEST_RNG_SEED_ENV: &str = {test_rng_seed_env_lit};
#[allow(dead_code)]
const PRIMARY_AUTH_ENV: &str = {primary_auth_env_lit};
#[allow(dead_code)]
const PRIMARY_AUTH_SCHEME: &str = {primary_auth_scheme_lit};
#[allow(dead_code)]
const REDACT_AUTH_HEADERS: &[&str] = &[{redact_headers_slice}];
#[allow(dead_code)]
const REDACT_AUTH_QUERY_PARAMS: &[&str] = &[{redact_query_slice}];
#[allow(dead_code)]
const OAUTH_AUTHORIZE_URL: &str = {oauth_authorize_url_lit};
#[allow(dead_code)]
const OAUTH_TOKEN_URL: &str = {oauth_token_url_lit};
#[allow(dead_code)]
const OAUTH_SCOPES: &[&str] = &[{oauth_scopes_slice}];
#[allow(dead_code)]
const AUTH_REFRESH_URL: &str = {auth_refresh_url_lit};
#[allow(dead_code)]
const MTLS_CERT_ENV: &str = {mtls_cert_env_lit};
#[allow(dead_code)]
const MTLS_KEY_ENV: &str = {mtls_key_env_lit};
#[allow(dead_code)]
const HMAC_ALGORITHM: &str = {hmac_algorithm_lit};
#[allow(dead_code)]
const HMAC_SIGNED_HEADERS: &[&str] = &[{hmac_signed_headers_slice}];

/// `true` when the generator filled in this auth setting.
fn is_configured(setting: &str) -> bool {{
    !setting.is_empty()
}}

fn has_entries(settings: &[&str]) -> bool {{
    !settings.is_empty()
}}
const COMPLETION_COMMANDS: &[&str] = &[{completion_slice}];
const EMBEDDED_CLISPEC: &str = {raw_spec_lit};

#[derive(Debug, Parser)]
#[command(
    name = {cli_name_lit},
    version = {version_lit},
    about = {desc_lit},
    after_help = {after_help_lit}
)]
struct Cli {{
    /// Output format; auto emits text on TTY and JSON when piped
    #[arg(short = 'o', long = "output", value_enum, default_value_t = runtime::OutputFormat::Auto, global = true)]
    output: runtime::OutputFormat,

    /// Hidden shorthand alias for --output json
    #[arg(long = "json", global = true, hide = true)]
    json_flag: bool,

    /// Suppress non-error diagnostics on stderr
    #[arg(short = 'q', long = "quiet", global = true)]
    quiet: bool,

    /// Force non-interactive mode even on a TTY
    #[arg(long = "no-input", global = true)]
    no_input: bool,

    /// Block any mutating command before execution
    #[arg(long = "read-only", global = true)]
    read_only: bool,

    /// Maximum bytes for structured JSON output before spilling to a temp file (default: 65536)
    #[arg(long = "max-bytes", global = true)]
    max_bytes: Option<usize>,

    /// Record redacted HTTP request/response packets to a HAR 1.2 file for debugging or replay
    #[arg(long = "record-har", global = true)]
    record_har: Option<String>,

    /// Linear plain-text output without tables or ANSI escapes
    #[arg(long = "plain", global = true)]
    plain: bool,

    /// Disable ANSI color and table formatting
    #[arg(long = "no-color", global = true)]
    no_color: bool,

    /// Listing photo rendering: off (default) or kitty
    #[arg(long = "images", global = true, value_enum, default_value_t = runtime::ImageMode::Off)]
    images: runtime::ImageMode,

    /// Alias for --images kitty
    #[arg(long = "kitty-images", global = true)]
    kitty_images: bool,

    /// Path to a Netscape cookies.txt or session config; cookie values stay off argv
    #[arg(long = "cookie-jar", global = true)]
    cookie_jar: Option<String>,

    #[command(subcommand)]
    command: Commands,
}}

#[derive(Debug, Clone)]
struct GlobalOpts {{
    format: runtime::ResolvedFormat,
    quiet: bool,
    #[allow(dead_code)]
    no_input: bool,
    read_only: bool,
    max_bytes: usize,
    max_bytes_explicit: Option<usize>,
    #[allow(dead_code)]
    plain: bool,
    #[allow(dead_code)]
    kitty_images: bool,
}}

#[derive(Debug, Subcommand)]
#[allow(clippy::enum_variant_names)]
enum Commands {{
    /// Print clispec v0.3 schema (offline, zero auth)
    #[command(name = "schema")]
    Schema {{
        /// Optional command prefix to narrow schema output
        subpath: Vec<String>,
    }},
    /// Check installation, config, and auth readiness
    #[command(name = "doctor")]
    Doctor,
    /// Print CLI version and build mode metadata
    #[command(name = "version")]
    Version,
    /// Generate shell completion script
    #[command(name = "completions")]
    Completions {{
        /// Target shell (bash, zsh, fish, powershell, elvish)
        shell: String,
    }},
    /// Run embedded MCP JSON-RPC 2.0 server over stdio
    #[command(name = "mcp-serve")]
    McpServe {{
        /// Optional comma-separated command families to expose
        #[arg(long = "families")]
        families: Option<String>,
    }},
{auth_variant_decl}{root_variants}}}

{extra_enums}{arg_structs}
/// Parses and runs on a thread with a 64 MiB stack: clap's command tree for a CLI with
/// hundreds of subcommands overflows the default 8 MiB main-thread stack in debug builds.
fn main() {{
    let worker = std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(run_main);
    match worker.map(std::thread::JoinHandle::join) {{
        Ok(Ok(())) => {{}}
        _ => std::process::exit(13),
    }}
}}

fn run_main() {{
    let raw_argv: Vec<String> = std::env::args().skip(1).collect();
    let cli = match Cli::try_parse() {{
        Ok(c) => c,
        Err(e) => {{
            match e.kind() {{
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => {{
                    let _ = e.print();
                    std::process::exit(0);
                }}
                _ => {{
                    let fmt = if runtime::json_requested(&raw_argv) {{
                        runtime::ResolvedFormat::Json
                    }} else {{
                        runtime::detect_format_from_argv()
                    }};
                    let err = runtime::CliError::new(
                        runtime::ErrorKind::Usage,
                        e.to_string().trim().to_string(),
                    )
                    .with_hint(format!(
                        "Run `{{CLI_NAME}} --help` or `{{CLI_NAME}} schema` for valid commands and flags"
                    ));
                    runtime::emit_error(&err, fmt);
                    std::process::exit(err.exit_code());
                }}
            }}
        }}
    }};

    if cli.plain && (cli.json_flag || matches!(cli.output, runtime::OutputFormat::Json | runtime::OutputFormat::Ndjson | runtime::OutputFormat::Yaml | runtime::OutputFormat::Toon)) {{
        let err = runtime::CliError::new(
            runtime::ErrorKind::Usage,
            "--plain cannot be combined with structured output formats".to_string(),
        )
        .with_hint("Use --plain or -o text for linear text, or --json for structured output");
        runtime::emit_error(&err, runtime::ResolvedFormat::Json);
        std::process::exit(err.exit_code());
    }}
    let kitty_images = cli.kitty_images || matches!(cli.images, runtime::ImageMode::Kitty);
    runtime::set_output_prefs(cli.plain, cli.no_color, kitty_images);
    runtime::set_cookie_jar_path(cli.cookie_jar.as_deref());
    let global_opts = GlobalOpts {{
        format: runtime::resolve_format(cli.output, cli.json_flag, cli.plain),
        quiet: cli.quiet,
        no_input: cli.no_input,
        read_only: cli.read_only || runtime::is_truthy_env(READ_ONLY_ENV),
        max_bytes: cli.max_bytes.unwrap_or(65536),
        max_bytes_explicit: cli.max_bytes,
        plain: cli.plain,
        kitty_images,
    }};
    let global = &global_opts;

    if let Some(har_path) = cli
        .record_har
        .as_deref()
        .map(str::to_string)
        .or_else(|| std::env::var(RECORD_HAR_ENV).ok().filter(|v| !v.trim().is_empty()))
    {{
        runtime::set_record_har_path(&har_path);
    }}

    let result = match cli.command {{
        Commands::Schema {{ subpath }} => handle_schema(&subpath, global),
        Commands::Doctor => handle_doctor(global),
        Commands::Version => handle_version(),
        Commands::Completions {{ shell }} => handle_completions(&shell),
        Commands::McpServe {{ families }} => handle_mcp_serve(families.as_deref(), global),
{auth_dispatch_arm}{root_match_arms}    }};

    match result {{
        Ok(runtime::CommandOutput::Data(val)) => {{
            if let Err(err) = runtime::emit_value(&val, global.format, global.max_bytes) {{
                runtime::emit_error(&err, global.format);
                std::process::exit(err.exit_code());
            }}
        }}
        Ok(runtime::CommandOutput::Opaque(bytes)) => {{
            if let Err(err) = runtime::emit_opaque(&bytes) {{
                runtime::emit_error(&err, global.format);
                std::process::exit(err.exit_code());
            }}
        }}
        Ok(runtime::CommandOutput::Stream(text)) => {{
            if let Err(err) = runtime::emit_stream_bounded(&text) {{
                runtime::emit_error(&err, global.format);
                std::process::exit(err.exit_code());
            }}
        }}
        Ok(runtime::CommandOutput::Done) => {{}}
        Err(err) => {{
            let _ = global.quiet;
            runtime::emit_error(&err, global.format);
            std::process::exit(err.exit_code());
        }}
    }}
}}

fn effective_base_url() -> String {{
    std::env::var(BASE_URL_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
}}

fn handle_schema(subpath: &[String], global: &GlobalOpts) -> Result<runtime::CommandOutput, runtime::CliError> {{
    let mut doc: Value = serde_json::from_str(EMBEDDED_CLISPEC).map_err(|e| {{
        runtime::CliError::new(runtime::ErrorKind::Internal, format!("invalid embedded schema: {{e}}"))
    }})?;
    let prefix = subpath.join(" ");
    let trimmed = prefix.trim();
    if !trimmed.is_empty()
        && let Some(cmds) = doc.get_mut("commands").and_then(Value::as_array_mut)
    {{
        let with_space = format!("{{trimmed}} ");
        cmds.retain(|item| {{
            item.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n == trimmed || n.starts_with(&with_space))
        }});
    }}
    let effective = match global.format {{
        runtime::ResolvedFormat::Text => runtime::ResolvedFormat::Json,
        other => other,
    }};
    // Schema output must never spill under the default 64 KiB cap; honor explicit --max-bytes if requested.
    runtime::emit_value(&doc, effective, global.max_bytes_explicit.unwrap_or(0))?;
    Ok(runtime::CommandOutput::Done)
}}

fn handle_version() -> Result<runtime::CommandOutput, runtime::CliError> {{
    Ok(runtime::CommandOutput::Data(json!({{
        "name": CLI_NAME,
        "version": CLI_VERSION,
        "build_mode": runtime::build_mode(),
    }})))
}}

fn handle_doctor(global: &GlobalOpts) -> Result<runtime::CommandOutput, runtime::CliError> {{
    let (auth_kind, auth_configured) = check_auth_state();
    Ok(runtime::CommandOutput::Data(json!({{
        "ok": true,
        "name": CLI_NAME,
        "version": CLI_VERSION,
        "build_mode": runtime::build_mode(),
        "base_url": effective_base_url(),
        "auth_kind": auth_kind,
        "auth_configured": auth_configured,
        "read_only": global.read_only,
        "tty": std::io::stdout().is_terminal(),
        "tui_enabled": runtime::tui_enabled(global.no_input),
        "motion_enabled": runtime::motion_enabled(),
    }})))
}}

#[allow(dead_code)]
fn auth_login_hint(auth_kind: &str) -> String {{
    if PRIMARY_AUTH_SCHEME == "password_login" {{
        return format!("Run `{{CLI_NAME}} auth login --username <user> --password-stdin`");
    }}
    let sample = if auth_kind == "basic_auth" {{
        "user:pass"
    }} else {{
        "$TOKEN"
    }};
    let mut hint = format!(
        "Run `printf '%s' \"{{sample}}\" | {{CLI_NAME}} auth login --token-stdin` or set {{PRIMARY_AUTH_ENV}}"
    );
    let mut meta: Vec<String> = Vec::new();
    if is_configured(OAUTH_AUTHORIZE_URL) {{
        meta.push(format!("authorize_url={{OAUTH_AUTHORIZE_URL}}"));
    }}
    if is_configured(OAUTH_TOKEN_URL) {{
        meta.push(format!("token_url={{OAUTH_TOKEN_URL}}"));
    }}
    if has_entries(OAUTH_SCOPES) {{
        meta.push(format!("scopes={{}}", OAUTH_SCOPES.join(" ")));
    }}
    if is_configured(AUTH_REFRESH_URL) {{
        meta.push(format!("refresh_url={{AUTH_REFRESH_URL}}"));
    }}
    if is_configured(MTLS_CERT_ENV) || is_configured(MTLS_KEY_ENV) {{
        meta.push(format!("cert_env={{MTLS_CERT_ENV}}, key_env={{MTLS_KEY_ENV}}"));
    }}
    if is_configured(HMAC_ALGORITHM) {{
        meta.push(format!("algorithm={{HMAC_ALGORITHM}}"));
    }}
    if has_entries(HMAC_SIGNED_HEADERS) {{
        meta.push(format!("signed_headers={{}}", HMAC_SIGNED_HEADERS.join(";")));
    }}
    if !meta.is_empty() {{
        hint.push_str(&format!(" ({{}})", meta.join(", ")));
    }}
    hint
}}

#[allow(dead_code)]
fn handle_auth_status(profile: Option<&str>) -> Result<runtime::CommandOutput, runtime::CliError> {{
    let (auth_kind, env_ok) = check_auth_env_state();
    let (_, primary_env_ok) = check_primary_auth_env_state();
    let (active_profile, _) = runtime::auth_store_list(CLI_NAME);
    let target_profile = profile
        .map(str::to_string)
        .unwrap_or_else(|| active_profile.clone());
    let stored_ok = runtime::auth_store_get_token(CLI_NAME, Some(&target_profile)).is_some();
    let authenticated = env_ok || stored_ok;
    let source = if env_ok {{
        "env"
    }} else if stored_ok {{
        "config"
    }} else {{
        "none"
    }};
    let mut payload = serde_json::Map::new();
    payload.insert("authenticated".to_string(), json!(authenticated));
    payload.insert("profile".to_string(), json!(target_profile));
    payload.insert("auth_kind".to_string(), json!(auth_kind));
    payload.insert("source".to_string(), json!(source));
    payload.insert("scheme".to_string(), json!(PRIMARY_AUTH_SCHEME));
    payload.insert("env_var".to_string(), json!(PRIMARY_AUTH_ENV));
    payload.insert("configured".to_string(), json!(primary_env_ok || stored_ok));
    payload.insert("alternatives".to_string(), Value::Array(auth_alternatives_status()));
    if let Some((_, entry)) = runtime::auth_store_entry(CLI_NAME, Some(&target_profile))
        && let Some(claims) = entry.get("claims")
    {{
        payload.insert("claims".to_string(), claims.clone());
    }}
    if is_configured(OAUTH_AUTHORIZE_URL) {{
        payload.insert("authorize_url".to_string(), json!(OAUTH_AUTHORIZE_URL));
    }}
    if is_configured(OAUTH_TOKEN_URL) {{
        payload.insert("token_url".to_string(), json!(OAUTH_TOKEN_URL));
    }}
    if has_entries(OAUTH_SCOPES) {{
        payload.insert("scopes".to_string(), json!(OAUTH_SCOPES));
    }}
    if is_configured(AUTH_REFRESH_URL) {{
        payload.insert("refresh_url".to_string(), json!(AUTH_REFRESH_URL));
    }}
    if is_configured(MTLS_CERT_ENV) {{
        let cert_ok = std::env::var(MTLS_CERT_ENV)
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        payload.insert("cert_env".to_string(), json!(MTLS_CERT_ENV));
        payload.insert("cert_configured".to_string(), json!(cert_ok));
    }}
    if is_configured(MTLS_KEY_ENV) {{
        let key_ok = std::env::var(MTLS_KEY_ENV)
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        payload.insert("key_env".to_string(), json!(MTLS_KEY_ENV));
        payload.insert("key_configured".to_string(), json!(key_ok));
    }}
    if is_configured(HMAC_ALGORITHM) {{
        payload.insert("algorithm".to_string(), json!(HMAC_ALGORITHM));
    }}
    if has_entries(HMAC_SIGNED_HEADERS) {{
        payload.insert("signed_headers".to_string(), json!(HMAC_SIGNED_HEADERS));
    }}
    Ok(runtime::CommandOutput::Data(Value::Object(payload)))
}}

#[allow(dead_code)]
fn handle_auth_login(token_stdin: bool, profile: &str) -> Result<runtime::CommandOutput, runtime::CliError> {{
    let (auth_kind, _) = check_auth_env_state();
    let token = if token_stdin {{
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf).map_err(|e| {{
            runtime::CliError::new(runtime::ErrorKind::Internal, format!("failed reading token from stdin: {{e}}"))
        }})?;
        let trimmed = buf.trim().to_string();
        if trimmed.is_empty() {{
            return Err(runtime::CliError::new(
                runtime::ErrorKind::Usage,
                "no token received on stdin",
            )
            .with_hint(auth_login_hint(auth_kind)));
        }}
        trimmed
    }} else if is_configured(PRIMARY_AUTH_ENV)
        && let Ok(env_val) = std::env::var(PRIMARY_AUTH_ENV)
        && !env_val.trim().is_empty()
    {{
        env_val.trim().to_string()
    }} else {{
        return Err(runtime::CliError::new(
            runtime::ErrorKind::Usage,
            "credentials must be supplied via --token-stdin or environment variable (never argv)",
        )
        .with_hint(auth_login_hint(auth_kind)));
    }};

    runtime::auth_store_save(CLI_NAME, profile, &token, auth_kind)?;
    Ok(runtime::CommandOutput::Data(json!({{
        "authenticated": true,
        "profile": profile,
        "auth_kind": auth_kind,
        "stored": true,
    }})))
}}

#[allow(dead_code)]
fn handle_auth_logout(profile: &str) -> Result<runtime::CommandOutput, runtime::CliError> {{
    runtime::auth_store_remove(CLI_NAME, profile)?;
    Ok(runtime::CommandOutput::Data(json!({{
        "logged_out": true,
        "profile": profile,
    }})))
}}

#[allow(dead_code)]
fn handle_auth_profiles() -> Result<runtime::CommandOutput, runtime::CliError> {{
    let (active_profile, profiles) = runtime::auth_store_list(CLI_NAME);
    Ok(runtime::CommandOutput::Data(json!({{
        "active_profile": active_profile,
        "profiles": profiles,
    }})))
}}

fn handle_completions(shell: &str) -> Result<runtime::CommandOutput, runtime::CliError> {{
    let script = runtime::render_completions(CLI_NAME, COMPLETION_COMMANDS, shell)?;
    Ok(runtime::CommandOutput::Opaque(script.into_bytes()))
}}

fn handle_mcp_serve(
    families: Option<&str>,
    global: &GlobalOpts,
) -> Result<runtime::CommandOutput, runtime::CliError> {{
    runtime::run_mcp_server(
        CLI_NAME,
        CLI_VERSION,
        EMBEDDED_CLISPEC,
        families,
        global.read_only,
        global.max_bytes,
    )?;
    Ok(runtime::CommandOutput::Done)
}}

{auth_check_body}
{auth_apply_body}
{handler_fns}"##
    );

    out
}

pub(crate) const GENERATED_RUNTIME_RS: &str = r####"#[allow(dead_code)]
mod runtime {
    use clap::ValueEnum;
    use serde_json::{Map, Value, json};
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Cursor, IsTerminal, Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
    pub enum OutputFormat {
        Auto,
        Text,
        Json,
        Ndjson,
        Yaml,
        Toon,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
    pub enum ImageMode {
        Off,
        Kitty,
    }

    static PLAIN_OUTPUT: AtomicBool = AtomicBool::new(false);
    static NO_COLOR_FLAG: AtomicBool = AtomicBool::new(false);
    static KITTY_IMAGES: AtomicBool = AtomicBool::new(false);
    static COOKIE_JAR_PATH: Mutex<Option<String>> = Mutex::new(None);

    pub fn set_output_prefs(plain: bool, no_color: bool, kitty_images: bool) {
        PLAIN_OUTPUT.store(plain, Ordering::Relaxed);
        NO_COLOR_FLAG.store(no_color, Ordering::Relaxed);
        KITTY_IMAGES.store(kitty_images, Ordering::Relaxed);
    }

    pub fn set_cookie_jar_path(path: Option<&str>) {
        if let Ok(mut slot) = COOKIE_JAR_PATH.lock() {
            *slot = path.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        }
    }

    pub fn apply_user_session_cookies(
        cookies: &mut Vec<String>,
        base_url: &str,
        cookie_env: &str,
        cookie_jar_env: &str,
    ) -> Result<(), CliError> {
        if let Some(header) = std::env::var(cookie_env)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            && !cookies.iter().any(|c| c == &header)
        {
            cookies.push(header);
        }
        let jar_path = COOKIE_JAR_PATH
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .or_else(|| {
                std::env::var(cookie_jar_env)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        let Some(path) = jar_path else {
            return Ok(());
        };
        let text = fs::read_to_string(&path).map_err(|e| {
            CliError::new(
                ErrorKind::Usage,
                format!("failed reading cookie jar '{path}': {e}"),
            )
            .with_hint("Pass --cookie-jar with a Netscape cookies.txt or session config you exported yourself")
        })?;
        let host = cookie_request_host(base_url);
        for pair in parse_cookie_jar_text(&text, &host) {
            if !cookies.iter().any(|c| c == &pair) {
                cookies.push(pair);
            }
        }
        Ok(())
    }

    fn cookie_request_host(base_url: &str) -> String {
        let rest = base_url
            .split("://")
            .nth(1)
            .unwrap_or(base_url);
        rest.split('/')
            .next()
            .unwrap_or(rest)
            .split(':')
            .next()
            .unwrap_or(rest)
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase()
    }

    fn parse_cookie_jar_text(text: &str, host: &str) -> Vec<String> {
        let trimmed = text.trim();
        if trimmed.starts_with('{')
            && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        {
            return parse_session_config(&val, host);
        }
        let netscape = parse_netscape_cookies(text, host);
        if !netscape.is_empty() {
            return netscape;
        }
        let mut out = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.contains('=') {
                out.push(line.trim_start_matches("Cookie:").trim().to_string());
            }
        }
        out
    }

    fn parse_session_config(val: &Value, host: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(cookie) = val
            .get("cookie")
            .or_else(|| val.get("cookies"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push(cookie.to_string());
        }
        if let Some(headers) = val.get("headers").and_then(Value::as_object)
            && let Some(cookie) = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                .and_then(|(_, v)| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            out.push(cookie.to_string());
        }
        if let Some(nested) = val.get("cookie_jar").and_then(Value::as_str)
            && let Ok(text) = fs::read_to_string(nested)
        {
            out.extend(parse_cookie_jar_text(&text, host));
        }
        out
    }

    fn parse_netscape_cookies(text: &str, host: &str) -> Vec<String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut out = Vec::new();
        for raw in text.lines() {
            let mut line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("#HttpOnly_") {
                line = rest;
            } else if line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 7 {
                continue;
            }
            let domain = cols[0].trim().trim_start_matches('.').to_ascii_lowercase();
            let include_sub = cols[1].eq_ignore_ascii_case("TRUE");
            let expires = cols[4].parse::<u64>().unwrap_or(0);
            if expires > 0 && expires < now {
                continue;
            }
            let name = cols[5].trim();
            let value = cols[6].trim();
            if name.is_empty() {
                continue;
            }
            let host_ok = host == domain
                || (include_sub && host.ends_with(&format!(".{domain}")))
                || host.ends_with(&format!(".{domain}"));
            if host_ok {
                out.push(format!("{name}={value}"));
            }
        }
        out
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ResolvedFormat {
        Text,
        Json,
        Ndjson,
        Yaml,
        Toon,
    }

    pub enum CommandOutput {
        Data(Value),
        Opaque(Vec<u8>),
        Stream(String),
        Done,
    }

    pub fn resolve_format(output: OutputFormat, json_flag: bool, plain_flag: bool) -> ResolvedFormat {
        if json_flag {
            return ResolvedFormat::Json;
        }
        if plain_flag {
            return ResolvedFormat::Text;
        }
        match output {
            OutputFormat::Auto => {
                if std::io::stdout().is_terminal() {
                    ResolvedFormat::Text
                } else {
                    ResolvedFormat::Json
                }
            }
            OutputFormat::Text => ResolvedFormat::Text,
            OutputFormat::Json => ResolvedFormat::Json,
            OutputFormat::Ndjson => ResolvedFormat::Ndjson,
            OutputFormat::Yaml => ResolvedFormat::Yaml,
            OutputFormat::Toon => ResolvedFormat::Toon,
        }
    }

    /// Maximum partial/complete line length (1 MiB) for NDJSON and stream output.
    pub const MAX_NDJSON_LINE_BYTES: usize = 1_048_576;

    pub fn build_mode() -> &'static str {
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    }

    pub fn json_requested(raw_argv: &[String]) -> bool {
        let mut requested = false;
        let mut idx = 0usize;
        while idx < raw_argv.len() {
            let a = raw_argv[idx].as_str();
            if a == "--" {
                break;
            }
            if a == "--json" || a.eq_ignore_ascii_case("--json=true") {
                requested = true;
            } else if a.eq_ignore_ascii_case("--json=false") {
                requested = false;
            } else if a == "-o" || a == "--output" || a == "--format" {
                if let Some(val) = raw_argv.get(idx + 1) {
                    requested = val.eq_ignore_ascii_case("json");
                    idx += 1;
                }
            } else if let Some(val) = a.strip_prefix("-o")
                && !val.is_empty()
            {
                requested = val.eq_ignore_ascii_case("json");
            } else if let Some(val) = a
                .strip_prefix("--output=")
                .or_else(|| a.strip_prefix("--format="))
            {
                requested = val.eq_ignore_ascii_case("json");
            }
            idx += 1;
        }
        requested
    }

    pub fn detect_format_from_argv() -> ResolvedFormat {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if json_requested(&args) {
            return ResolvedFormat::Json;
        }
        let mut idx = 0usize;
        while idx < args.len() {
            let a = args[idx].as_str();
            if a == "--" {
                break;
            }
            if a == "-o" || a == "--output" || a == "--format" {
                if let Some(val) = args.get(idx + 1) {
                    return parse_format_str(val);
                }
            } else if let Some(val) = a.strip_prefix("-o")
                && !val.is_empty()
            {
                return parse_format_str(val);
            } else if let Some(val) = a
                .strip_prefix("--output=")
                .or_else(|| a.strip_prefix("--format="))
            {
                return parse_format_str(val);
            }
            idx += 1;
        }
        if args.iter().any(|a| a == "--plain") {
            return ResolvedFormat::Text;
        }
        resolve_format(OutputFormat::Auto, false, false)
    }

    fn parse_format_str(s: &str) -> ResolvedFormat {
        match s.to_ascii_lowercase().as_str() {
            "text" => ResolvedFormat::Text,
            "json" => ResolvedFormat::Json,
            "ndjson" => ResolvedFormat::Ndjson,
            "yaml" => ResolvedFormat::Yaml,
            "toon" => ResolvedFormat::Toon,
            _ => resolve_format(OutputFormat::Auto, false, false),
        }
    }

    pub fn is_truthy_env(var: &str) -> bool {
        std::env::var(var)
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    }

    pub fn tui_enabled(no_input: bool) -> bool {
        std::io::stdout().is_terminal() && !no_input && !is_truthy_env("NO_TUI")
    }

    pub fn motion_enabled() -> bool {
        std::io::stdout().is_terminal()
            && !is_truthy_env("NO_MOTION")
            && !is_truthy_env("REDUCED_MOTION")
    }

    pub fn emit_stream_bounded(text: &str) -> Result<(), CliError> {
        let mut out = std::io::stdout().lock();
        for chunk in text.split_inclusive('\n') {
            let line_len = chunk.trim_end_matches(['\r', '\n']).len();
            if line_len > MAX_NDJSON_LINE_BYTES {
                return Err(CliError::new(
                    ErrorKind::Internal,
                    format!(
                        "stream line size {line_len} exceeds 1 MiB ({MAX_NDJSON_LINE_BYTES} bytes) cap"
                    ),
                )
                .with_hint("Reduce stream record size or filter fields before streaming"));
            }
            out.write_all(chunk.as_bytes()).map_err(|e| {
                CliError::new(ErrorKind::Internal, format!("stdout write failed: {e}"))
            })?;
        }
        out.flush()
            .map_err(|e| CliError::new(ErrorKind::Internal, format!("stdout flush failed: {e}")))?;
        Ok(())
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ErrorKind {
        Usage,
        Auth,
        NotFound,
        Conflict,
        ConfirmationRequired,
        TtyRequired,
        RateLimit,
        Network,
        PolicyDenied,
        BotChallengeRequired,
        AttestationUnsupported,
        Internal,
    }

    impl ErrorKind {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::Usage => "usage",
                Self::Auth => "auth",
                Self::NotFound => "not_found",
                Self::Conflict => "conflict",
                Self::ConfirmationRequired => "confirmation_required",
                Self::TtyRequired => "tty_required",
                Self::RateLimit => "rate_limit",
                Self::Network => "network",
                Self::PolicyDenied => "policy_denied",
                Self::BotChallengeRequired => "bot_challenge_required",
                Self::AttestationUnsupported => "attestation_unsupported",
                Self::Internal => "internal",
            }
        }

        pub fn exit_code(self) -> i32 {
            match self {
                Self::Usage => 2,
                Self::Auth => 3,
                Self::NotFound => 4,
                Self::Conflict => 5,
                Self::ConfirmationRequired => 6,
                Self::TtyRequired => 7,
                Self::RateLimit => 8,
                Self::Network => 9,
                Self::PolicyDenied => 10,
                Self::BotChallengeRequired => 11,
                Self::AttestationUnsupported => 12,
                Self::Internal => 13,
            }
        }

        pub fn retryable(self) -> bool {
            matches!(self, Self::RateLimit | Self::Network)
        }
    }

    #[derive(Debug, Clone)]
    pub struct CliError {
        pub kind: ErrorKind,
        pub message: String,
        pub hint: Option<String>,
        pub details: Option<Box<Value>>,
        pub retryable_override: Option<bool>,
    }

    impl CliError {
        pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
            Self {
                kind,
                message: message.into(),
                hint: None,
                details: None,
                retryable_override: None,
            }
        }

        pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
            self.hint = Some(hint.into());
            self
        }

        pub fn with_details(mut self, details: Value) -> Self {
            self.details = Some(Box::new(details));
            self
        }

        pub fn with_retryable(mut self, retryable: bool) -> Self {
            self.retryable_override = Some(retryable);
            self
        }

        pub fn exit_code(&self) -> i32 {
            self.kind.exit_code()
        }

        pub fn to_envelope_json(&self) -> String {
            let mut inner = Map::new();
            inner.insert("kind".to_string(), Value::String(self.kind.as_str().to_string()));
            inner.insert("message".to_string(), Value::String(self.message.clone()));
            if let Some(hint) = &self.hint {
                inner.insert("hint".to_string(), Value::String(hint.clone()));
            }
            let retryable = self.retryable_override.unwrap_or_else(|| self.kind.retryable());
            inner.insert("retryable".to_string(), Value::Bool(retryable));
            inner.insert("exit_code".to_string(), Value::Number(self.kind.exit_code().into()));
            if let Some(details) = &self.details {
                inner.insert("details".to_string(), (**details).clone());
            }
            let mut root = Map::new();
            root.insert("error".to_string(), Value::Object(inner));
            serde_json::to_string(&Value::Object(root)).unwrap_or_else(|_| {
                "{\"error\":{\"kind\":\"internal\",\"message\":\"serialization error\",\"retryable\":false,\"exit_code\":13}}".to_string()
            })
        }

        pub fn format_human(&self) -> String {
            match &self.hint {
                Some(h) => format!("Error [{}]: {}\nHint: {h}", self.kind.as_str(), self.message),
                None => format!("Error [{}]: {}", self.kind.as_str(), self.message),
            }
        }
    }

    pub fn emit_error(err: &CliError, fmt: ResolvedFormat) {
        match fmt {
            ResolvedFormat::Text => eprintln!("{}", err.format_human()),
            ResolvedFormat::Json
            | ResolvedFormat::Ndjson
            | ResolvedFormat::Yaml
            | ResolvedFormat::Toon => eprintln!("{}", err.to_envelope_json()),
        }
    }

    pub fn emit_opaque(bytes: &[u8]) -> Result<(), CliError> {
        let mut out = std::io::stdout().lock();
        out.write_all(bytes)
            .map_err(|e| CliError::new(ErrorKind::Internal, format!("stdout write failed: {e}")))?;
        out.flush()
            .map_err(|e| CliError::new(ErrorKind::Internal, format!("stdout flush failed: {e}")))?;
        Ok(())
    }

    pub fn emit_value(val: &Value, fmt: ResolvedFormat, max_bytes: usize) -> Result<(), CliError> {
        match fmt {
            ResolvedFormat::Json => {
                let s = serde_json::to_string_pretty(val).map_err(|e| {
                    CliError::new(ErrorKind::Internal, format!("json encode failed: {e}"))
                })?;
                if max_bytes > 0 && s.len() > max_bytes {
                    let spill_path = std::env::temp_dir().join(format!(
                        "{}-spill-{}-{:016x}.json",
                        super::CLI_NAME,
                        std::process::id(),
                        next_deterministic_u64()
                    ));
                    write_atomic_secure(&spill_path, s.as_bytes())?;
                    let summary = json!({
                        "spilled": true,
                        "path": spill_path.to_string_lossy(),
                        "total_bytes": s.len(),
                        "hint": "Narrow with --fields or --limit",
                    });
                    let compact = serde_json::to_string(&summary).map_err(|e| {
                        CliError::new(ErrorKind::Internal, format!("json encode failed: {e}"))
                    })?;
                    println!("{compact}");
                } else {
                    println!("{s}");
                }
            }
            ResolvedFormat::Ndjson => {
                if let Some(arr) = val.as_array() {
                    for item in arr {
                        emit_ndjson_line(item)?;
                    }
                } else if let Some(items) = val.get("items").and_then(Value::as_array) {
                    for item in items {
                        emit_ndjson_line(item)?;
                    }
                } else {
                    emit_ndjson_line(val)?;
                }
            }
            ResolvedFormat::Yaml => {
                println!("{}", render_yaml(val, 0));
            }
            ResolvedFormat::Toon => {
                println!("{}", render_toon(val));
            }
            ResolvedFormat::Text => {
                if linear_text_enabled() {
                    println!("{}", render_plain(val));
                } else {
                    println!("{}", render_text(val));
                }
                if KITTY_IMAGES.load(Ordering::Relaxed) {
                    emit_kitty_images(val)?;
                }
            }
        }
        Ok(())
    }

    fn emit_ndjson_line(item: &Value) -> Result<(), CliError> {
        let line = serde_json::to_string(item).map_err(|e| {
            CliError::new(ErrorKind::Internal, format!("ndjson encode failed: {e}"))
        })?;
        if line.len() > MAX_NDJSON_LINE_BYTES {
            return Err(CliError::new(
                ErrorKind::Internal,
                format!(
                    "ndjson line size {} exceeds 1 MiB ({MAX_NDJSON_LINE_BYTES} bytes) cap",
                    line.len()
                ),
            )
            .with_hint("Narrow fields with --fields or reduce page size with --limit"));
        }
        println!("{line}");
        Ok(())
    }

    fn render_text(val: &Value) -> String {
        if let Some(obj) = val.as_object() {
            if let Some(items) = obj.get("items").and_then(Value::as_array) {
                let mut out = render_table(items);
                let mut meta = Vec::new();
                for (k, v) in obj {
                    if k != "items" {
                        meta.push(format!("{k}={}", scalar_text(v)));
                    }
                }
                if !meta.is_empty() {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(&meta.join("  "));
                }
                return out;
            }
            let mut lines = Vec::new();
            for (k, v) in obj {
                lines.push(format!("{k}: {}", scalar_text(v)));
            }
            return lines.join("\n");
        }
        if let Some(arr) = val.as_array() {
            return render_table(arr);
        }
        scalar_text(val)
    }

    fn render_table(items: &[Value]) -> String {
        if items.is_empty() {
            return "(empty)".to_string();
        }
        let Some(first_obj) = items.first().and_then(Value::as_object) else {
            return items.iter().map(scalar_text).collect::<Vec<_>>().join("\n");
        };
        let cols: Vec<String> = first_obj.keys().cloned().collect();
        if cols.is_empty() {
            return "(empty)".to_string();
        }
        let mut widths: Vec<usize> = cols.iter().map(String::len).collect();
        let mut rows: Vec<Vec<String>> = Vec::with_capacity(items.len());
        for item in items {
            let mut row = Vec::with_capacity(cols.len());
            for (idx, col) in cols.iter().enumerate() {
                let cell = item.get(col).map(scalar_text).unwrap_or_default();
                if cell.len() > widths[idx] {
                    widths[idx] = cell.len();
                }
                row.push(cell);
            }
            rows.push(row);
        }
        let mut out = Vec::with_capacity(rows.len() + 2);
        let header = cols
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:width$}", width = widths[i]))
            .collect::<Vec<_>>()
            .join("  ");
        let sep = widths
            .iter()
            .map(|w| "-".repeat(*w))
            .collect::<Vec<_>>()
            .join("  ");
        out.push(header);
        out.push(sep);
        for row in rows {
            let line = row
                .iter()
                .enumerate()
                .map(|(i, c)| format!("{c:width$}", width = widths[i]))
                .collect::<Vec<_>>()
                .join("  ");
            out.push(line);
        }
        out.join("\n")
    }

    fn linear_text_enabled() -> bool {
        PLAIN_OUTPUT.load(Ordering::Relaxed)
            || NO_COLOR_FLAG.load(Ordering::Relaxed)
            || std::env::var_os("NO_COLOR").is_some()
            || !std::io::stdout().is_terminal()
            || std::env::var("TERM").ok().is_some_and(|t| t == "dumb")
    }

    fn render_plain(val: &Value) -> String {
        let mut lines = Vec::new();
        render_plain_value(val, None, &mut lines);
        if lines.is_empty() {
            "(empty)".to_string()
        } else {
            lines.join("\n")
        }
    }

    fn render_plain_value(val: &Value, prefix: Option<&str>, lines: &mut Vec<String>) {
        match val {
            Value::Object(map) => {
                if let Some(items) = map.get("items").and_then(Value::as_array) {
                    if items.is_empty() {
                        lines.push("items: (empty)".to_string());
                    }
                    for (idx, item) in items.iter().enumerate() {
                        lines.push(format!("listing {}", idx + 1));
                        render_plain_value(item, None, lines);
                    }
                    for (k, v) in map {
                        if k != "items" {
                            render_plain_field(k, v, lines);
                        }
                    }
                    return;
                }
                if let Some(item) = map.get("item") {
                    lines.push("listing 1".to_string());
                    render_plain_value(item, None, lines);
                    for (k, v) in map {
                        if k != "item" && k != "items" {
                            render_plain_field(k, v, lines);
                        }
                    }
                    return;
                }
                for (k, v) in map {
                    if k == "image" && map.contains_key("images") {
                        continue;
                    }
                    let key = match prefix {
                        Some(p) => format!("{p}.{k}"),
                        None => k.clone(),
                    };
                    render_plain_field(&key, v, lines);
                }
            }
            Value::Array(arr) => {
                if arr.iter().all(|v| v.is_object()) {
                    for (idx, item) in arr.iter().enumerate() {
                        lines.push(format!("listing {}", idx + 1));
                        render_plain_value(item, None, lines);
                    }
                } else {
                    for (idx, item) in arr.iter().enumerate() {
                        let key = match prefix {
                            Some(p) => format!("{p}[{}]", idx + 1),
                            None => format!("item {}", idx + 1),
                        };
                        render_plain_field(&key, item, lines);
                    }
                }
            }
            other => {
                let text = scalar_text(other);
                match prefix {
                    Some(p) => lines.push(format!("{p}: {text}")),
                    None => lines.push(text),
                }
            }
        }
    }

    fn render_plain_field(key: &str, val: &Value, lines: &mut Vec<String>) {
        match val {
            Value::Array(arr) if key == "images" || key == "image" || key.ends_with(".images") => {
                for item in arr {
                    if let Some(url) = item.as_str() {
                        lines.push(format!("image: {url}"));
                    } else if let Some(obj) = item.as_object() {
                        let url = obj
                            .get("url")
                            .or_else(|| obj.get("src"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let alt = obj
                            .get("alt")
                            .or_else(|| obj.get("caption"))
                            .or_else(|| obj.get("title"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        lines.push(format!("image: {url}"));
                        if !alt.is_empty() {
                            lines.push(format!("image_alt: {alt}"));
                        }
                    }
                }
            }
            Value::Object(_) | Value::Array(_) => render_plain_value(val, Some(key), lines),
            other => lines.push(format!("{key}: {}", scalar_text(other))),
        }
    }

    fn render_toon(val: &Value) -> String {
        if let Some(obj) = val.as_object() {
            if let Some(items) = obj.get("items").and_then(Value::as_array) {
                let mut lines = Vec::new();
                lines.push(render_toon_array("items", items));
                for (k, v) in obj {
                    if k != "items" {
                        lines.push(format!("{k}: {}", scalar_text(v)));
                    }
                }
                return lines.join("\n");
            }
            let mut lines = Vec::new();
            for (k, v) in obj {
                if let Some(arr) = v.as_array() {
                    lines.push(render_toon_array(k, arr));
                } else {
                    lines.push(format!("{k}: {}", scalar_text(v)));
                }
            }
            return lines.join("\n");
        }
        if let Some(arr) = val.as_array() {
            return render_toon_array("", arr);
        }
        scalar_text(val)
    }

    fn render_toon_array(name: &str, items: &[Value]) -> String {
        let Some(first_obj) = items.first().and_then(Value::as_object) else {
            let vals: Vec<String> = items.iter().map(scalar_text).collect();
            return format!("{name}[{}]: {}", items.len(), vals.join(","));
        };
        let cols: Vec<String> = first_obj.keys().cloned().collect();
        let mut out = format!("{name}[{}]{{{}}}:", items.len(), cols.join(","));
        for item in items {
            let row = cols
                .iter()
                .map(|c| item.get(c).map(toon_cell).unwrap_or_default())
                .collect::<Vec<_>>()
                .join(",");
            out.push_str("\n  ");
            out.push_str(&row);
        }
        out
    }

    fn toon_cell(v: &Value) -> String {
        let s = scalar_text(v);
        if s.contains(',') || s.contains('\n') {
            serde_json::to_string(&s).unwrap_or(s)
        } else {
            s
        }
    }

    fn render_yaml(val: &Value, indent: usize) -> String {
        let pad = " ".repeat(indent);
        match val {
            Value::Null => "null".to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::String(s) => yaml_scalar(s),
            Value::Array(arr) => {
                if arr.is_empty() {
                    return "[]".to_string();
                }
                let mut lines = Vec::new();
                for item in arr {
                    match item {
                        Value::Object(_) | Value::Array(_) => {
                            let nested = render_yaml(item, indent + 2);
                            let mut sub = nested.lines();
                            if let Some(first) = sub.next() {
                                lines.push(format!("{pad}- {}", first.trim_start()));
                                for rest in sub {
                                    lines.push(rest.to_string());
                                }
                            }
                        }
                        _ => lines.push(format!("{pad}- {}", render_yaml(item, indent + 2))),
                    }
                }
                lines.join("\n")
            }
            Value::Object(map) => {
                if map.is_empty() {
                    return "{}".to_string();
                }
                let mut lines = Vec::new();
                for (k, v) in map {
                    match v {
                        Value::Object(m) if !m.is_empty() => {
                            lines.push(format!("{pad}{k}:\n{}", render_yaml(v, indent + 2)));
                        }
                        Value::Array(a) if !a.is_empty() => {
                            lines.push(format!("{pad}{k}:\n{}", render_yaml(v, indent + 2)));
                        }
                        _ => lines.push(format!("{pad}{k}: {}", render_yaml(v, indent + 2))),
                    }
                }
                lines.join("\n")
            }
        }
    }

    fn yaml_scalar(s: &str) -> String {
        let needs_quote = s.is_empty()
            || s.contains('\n')
            || s.contains(':')
            || s.contains('#')
            || s.starts_with(' ')
            || s.ends_with(' ')
            || matches!(s, "true" | "false" | "null" | "yes" | "no");
        if needs_quote {
            serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
        } else {
            s.to_string()
        }
    }

    fn strip_plain_html(input: &str) -> String {
        if !input.contains('<') {
            return input.to_string();
        }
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

    fn scalar_text(v: &Value) -> String {
        match v {
            Value::Null => "null".to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::String(s) => strip_plain_html(s),
            other => serde_json::to_string(other).unwrap_or_default(),
        }
    }

    pub fn project_fields(val: Value, fields_csv: &str) -> Value {
        let fields: Vec<String> = fields_csv
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if fields.is_empty() {
            return val;
        }
        match val {
            Value::Object(mut map) => {
                if let Some(Value::Array(items)) = map.remove("items") {
                    let projected_items: Vec<Value> = items
                        .into_iter()
                        .map(|item| project_object(item, &fields))
                        .collect();
                    let mut out = Map::new();
                    out.insert("items".to_string(), Value::Array(projected_items));
                    for (k, v) in map {
                        out.insert(k, v);
                    }
                    Value::Object(out)
                } else {
                    project_object(Value::Object(map), &fields)
                }
            }
            Value::Array(items) => Value::Array(
                items
                    .into_iter()
                    .map(|item| project_object(item, &fields))
                    .collect(),
            ),
            other => other,
        }
    }

    fn project_object(val: Value, fields: &[String]) -> Value {
        let Value::Object(mut map) = val else {
            return val;
        };
        let mut out = Map::new();
        for f in fields {
            if let Some(v) = map.remove(f) {
                out.insert(f.clone(), v);
            }
        }
        Value::Object(out)
    }

    pub fn percent_encode(input: &str) -> String {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(input.len());
        for b in input.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
        out
    }

    pub fn apply_path_or_url(template: &str, name: &str, value: &str) -> String {
        let trimmed = value.trim();
        if let Some(path) = absolute_url_path(trimmed) {
            return path;
        }
        if trimmed.starts_with('/') {
            return trimmed.to_string();
        }
        let encoded = if trimmed.contains('/') {
            trimmed
                .split('/')
                .map(percent_encode)
                .collect::<Vec<_>>()
                .join("/")
        } else {
            percent_encode(trimmed)
        };
        template.replace(&format!("{{{name}}}"), &encoded)
    }

    fn absolute_url_path(value: &str) -> Option<String> {
        let rest = value
            .strip_prefix("https://")
            .or_else(|| value.strip_prefix("http://"))?;
        let path = rest.find('/').map(|idx| &rest[idx..]).unwrap_or("/");
        Some(path.to_string())
    }

    pub fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
            let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(triple & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    pub fn confirm_destructive(cmd: &str, yes: bool, no_input: bool) -> Result<(), CliError> {
        if yes {
            return Ok(());
        }
        let interactive = !no_input
            && std::io::stdin().is_terminal()
            && std::io::stderr().is_terminal();
        if !interactive {
            return Err(CliError::new(
                ErrorKind::ConfirmationRequired,
                format!("Destructive command '{cmd}' requires --yes without a TTY"),
            )
            .with_hint("Re-run with --yes to confirm or --dry-run to preview"));
        }
        eprint!("Confirm destructive command '{cmd}'? [y/N]: ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            return Err(CliError::new(
                ErrorKind::ConfirmationRequired,
                format!("Confirmation aborted for '{cmd}'"),
            ));
        }
        let ans = line.trim().to_ascii_lowercase();
        if ans == "y" || ans == "yes" {
            Ok(())
        } else {
            Err(CliError::new(
                ErrorKind::ConfirmationRequired,
                format!("Destructive command '{cmd}' was not confirmed"),
            )
            .with_hint("Re-run with --yes to bypass interactive confirmation"))
        }
    }

    pub fn redact_headers(headers: &[(String, String)]) -> Vec<Value> {
        const SENSITIVE: &[&str] = &[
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
        headers
            .iter()
            .map(|(k, v)| {
                let lower = k.to_ascii_lowercase();
                let is_sensitive = SENSITIVE.contains(&lower.as_str())
                    || super::REDACT_AUTH_HEADERS
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case(k));
                let value = if is_sensitive {
                    if (lower == "authorization" || lower == "proxy-authorization")
                        && let Some((scheme, _)) = v.trim().split_once(' ')
                    {
                        if scheme.eq_ignore_ascii_case("basic") {
                            "Basic <REDACTED>".to_string()
                        } else {
                            format!("{scheme} <REDACTED>")
                        }
                    } else {
                        "<REDACTED>".to_string()
                    }
                } else {
                    v.clone()
                };
                json!({"name": k, "value": value})
            })
            .collect()
    }

    pub fn redact_query_url(url: &str) -> String {
        if !super::has_entries(super::REDACT_AUTH_QUERY_PARAMS) {
            return url.to_string();
        }
        let Some((base, query)) = url.split_once('?') else {
            return url.to_string();
        };
        let redacted_pairs: Vec<String> = query
            .split('&')
            .map(|pair| {
                if let Some((k, _)) = pair.split_once('=') {
                    let is_secret = super::REDACT_AUTH_QUERY_PARAMS.iter().any(|p| {
                        p.eq_ignore_ascii_case(k) || percent_encode(p).eq_ignore_ascii_case(k)
                    });
                    if is_secret {
                        format!("{k}=<REDACTED>")
                    } else {
                        pair.to_string()
                    }
                } else {
                    pair.to_string()
                }
            })
            .collect();
        format!("{base}?{}", redacted_pairs.join("&"))
    }

    pub struct WireRequestSpec {
        pub command: &'static str,
        pub method: &'static str,
        pub base_url: String,
        pub path_and_query: String,
        pub headers: Vec<(String, String)>,
        pub body: Option<Value>,
        pub raw_body: Option<Vec<u8>>,
    }

    pub struct HttpResponse {
        pub status: u16,
        pub headers: Vec<(String, String)>,
        pub body: Vec<u8>,
    }

    #[allow(dead_code)]
    fn media_type_for(file_name: &str) -> &'static str {
        let ext = file_name.rsplit('.').next().unwrap_or_default().to_ascii_lowercase();
        match ext.as_str() {
            "jpg" | "jpeg" => "image/jpeg",
            "png" => "image/png",
            "gif" => "image/gif",
            "webp" => "image/webp",
            "heic" => "image/heic",
            "mp4" => "video/mp4",
            "mov" => "video/quicktime",
            "pdf" => "application/pdf",
            _ => "application/octet-stream",
        }
    }

    #[allow(dead_code)]
    pub fn build_multipart_body(
        fields: &[(String, String)],
        boundary: &str,
    ) -> Result<Vec<u8>, CliError> {
        let mut out = Vec::new();
        for (name, val) in fields {
            out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            let clean_name = name.replace(['"', '\r', '\n'], "_");
            if let Some(path_str) = val.strip_prefix('@') {
                let bytes = std::fs::read(path_str).map_err(|e| {
                    CliError::new(
                        ErrorKind::NotFound,
                        format!("failed to read multipart file '{path_str}': {e}"),
                    )
                })?;
                let file_name = std::path::Path::new(path_str)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("upload.bin")
                    .replace(['"', '\r', '\n'], "_");
                out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{clean_name}\"; filename=\"{file_name}\"\r\nContent-Type: {}\r\n\r\n",
                        media_type_for(&file_name)
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(&bytes);
                out.extend_from_slice(b"\r\n");
            } else {
                out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{clean_name}\"\r\n\r\n")
                        .as_bytes(),
                );
                out.extend_from_slice(val.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
        out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        Ok(out)
    }

    #[allow(dead_code)]
    /// Hidden CSRF/XSRF inputs from a public login form.
    pub fn extract_html_csrf_fields(html: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let lower = html.to_ascii_lowercase();
        let mut rest = html;
        let mut rest_lower = lower.as_str();
        while let Some(idx) = rest_lower.find("<input") {
            rest = rest.get(idx..).unwrap_or("");
            rest_lower = rest_lower.get(idx..).unwrap_or("");
            let end = rest.find('>').unwrap_or(rest.len());
            let tag = rest.get(..end).unwrap_or("");
            rest = rest.get(end..).unwrap_or("");
            rest_lower = rest_lower.get(end..).unwrap_or("");
            let tag_lower = tag.to_ascii_lowercase();
            if !(tag_lower.contains("csrf")
                || tag_lower.contains("xsrf")
                || tag_lower.contains("authenticity_token")
                || tag_lower.contains("name=\"_token\"")
                || tag_lower.contains("name='_token'"))
            {
                continue;
            }
            let name = html_attr(tag, "name").unwrap_or_default();
            let value = html_attr(tag, "value").unwrap_or_default();
            if !name.is_empty() {
                out.push((name, value));
            }
            if out.len() >= 8 {
                break;
            }
        }
        out
    }

    fn html_attr(tag: &str, name: &str) -> Option<String> {
        let lower = tag.to_ascii_lowercase();
        let key = format!("{name}=");
        let idx = lower.find(&key)?;
        let after = tag.get(idx + key.len()..)?.trim_start();
        let value = if let Some(stripped) = after.strip_prefix('"') {
            stripped.split('"').next().unwrap_or("")
        } else if let Some(stripped) = after.strip_prefix('\'') {
            stripped.split('\'').next().unwrap_or("")
        } else {
            after.split_whitespace().next().unwrap_or("")
        };
        Some(value.to_string())
    }

    pub fn build_form_urlencoded_body(fields: &[(String, String)]) -> Vec<u8> {
        fields
            .iter()
            .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
            .collect::<Vec<_>>()
            .join("&")
            .into_bytes()
    }

    #[allow(dead_code)]
    pub fn sigv4_amz_date() -> String {
        if let Ok(fixed) = std::env::var(super::TEST_CLOCK_ENV)
            && !fixed.trim().is_empty()
        {
            let digits: String = fixed.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 14 {
                return format!("{}T{}Z", &digits[..8], &digits[8..14]);
            }
        }
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!("19700101T{:06}Z", secs % 86400)
    }

    #[allow(dead_code)]
    pub fn hmac_signature_hex(secret: &str, payload: &str) -> String {
        // Deterministic keyed 256-bit digest (zero external crypto deps in standalone generated CLI).
        let mut h: [u64; 4] = [
            0xcbf2_9ce4_8422_2325,
            0x8422_2325_cbf2_9ce4,
            0x1000_0000_01b3_9e37,
            0x9e37_79b9_7f4a_7c15,
        ];
        for (idx, b) in secret.as_bytes().iter().chain(b":").chain(payload.as_bytes()).enumerate() {
            let slot = idx & 3;
            h[slot] = h[slot].wrapping_mul(0x0000_0100_0000_01b3) ^ u64::from(*b);
            h[(slot + 1) & 3] = h[(slot + 1) & 3].rotate_left(7) ^ h[slot];
        }
        format!("{:016x}{:016x}{:016x}{:016x}", h[0], h[1], h[2], h[3])
    }

    pub fn build_dry_run_preview(req: &WireRequestSpec) -> Value {
        let full_url = redact_query_url(&format!(
            "{}{}",
            req.base_url.trim_end_matches('/'),
            req.path_and_query
        ));
        json!({
            "dry_run": true,
            "command": req.command,
            "method": req.method,
            "url": full_url,
            "headers": redact_headers(&req.headers),
            "body": req.body,
        })
    }

    static RECORD_HAR_PATH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

    pub fn set_record_har_path(path: &str) {
        let _ = RECORD_HAR_PATH.set(std::path::PathBuf::from(path));
    }

    fn is_sensitive_har_header(name: &str) -> bool {
        let low = name.to_ascii_lowercase();
        matches!(
            low.as_str(),
            "authorization"
                | "cookie"
                | "set-cookie"
                | "proxy-authorization"
                | "x-api-key"
                | "api-key"
                | "x-auth-token"
                | "x-access-token"
                | "x-csrf-token"
                | "x-xsrf-token"
                | "x-csrftoken"
                | "x-amz-security-token"
                | "x-goog-api-key"
                | "x-functions-key"
                | "x-vault-token"
        ) || low.contains("token")
            || low.contains("secret")
            || low.contains("auth")
            || low.contains("key")
            || low.contains("cookie")
            || low.contains("session")
            || low.contains("password")
            || low.contains("passwd")
            || low.contains("credential")
            || super::REDACT_AUTH_HEADERS
                .iter()
                .any(|h| h.eq_ignore_ascii_case(name))
    }

    fn scrub_har_text(input: &str) -> String {
        let is_b64url = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'=');
        let is_tok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=' | b'~');
        let bytes = input.as_bytes();
        let len = bytes.len();
        let mut out = String::with_capacity(len);
        let mut i = 0usize;
        while i < len {
            // 1. Bearer token (case-insensitive).
            if i + 7 < len
                && bytes[i..i + 7].eq_ignore_ascii_case(b"bearer ")
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            {
                let mut p = i + 7;
                while p < len && is_tok(bytes[p]) {
                    p += 1;
                }
                if p - (i + 7) >= 8 {
                    out.push_str("Bearer <REDACTED>");
                    i = p;
                    continue;
                }
            }
            // 2. AWS Access Key ID (AKIA/ASIA + 16 uppercase alnum).
            if i + 20 <= len
                && (&bytes[i..i + 4] == b"AKIA" || &bytes[i..i + 4] == b"ASIA")
                && bytes[i + 4..i + 20]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                out.push_str("<REDACTED:AWS_KEY>");
                i += 20;
                continue;
            }
            // 3. GitHub tokens (ghp_/gho_/ghu_/ghs_/ghr_/github_pat_).
            let gh_prefix = if i + 11 < len && &bytes[i..i + 11] == b"github_pat_" {
                Some(11usize)
            } else if i + 4 < len
                && matches!(
                    &bytes[i..i + 4],
                    b"ghp_" | b"gho_" | b"ghu_" | b"ghs_" | b"ghr_"
                )
            {
                Some(4usize)
            } else {
                None
            };
            if let Some(plen) = gh_prefix {
                let mut p = i + plen;
                while p < len && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
                    p += 1;
                }
                if p - (i + plen) >= 16 {
                    out.push_str("<REDACTED:GH_TOKEN>");
                    i = p;
                    continue;
                }
            }
            // 4. Stripe keys (sk_live_/rk_live_/sk_test_/rk_test_).
            if i + 20 <= len
                && matches!(
                    &bytes[i..i + 8],
                    b"sk_live_" | b"rk_live_" | b"sk_test_" | b"rk_test_"
                )
            {
                let mut p = i + 8;
                while p < len && bytes[p].is_ascii_alphanumeric() {
                    p += 1;
                }
                if p - (i + 8) >= 12 {
                    out.push_str("<REDACTED:STRIPE_KEY>");
                    i = p;
                    continue;
                }
            }
            // 5. JWT (eyJ<hdr>.<payload>.<sig>).
            if i + 24 <= len && &bytes[i..i + 3] == b"eyJ" {
                let mut p1 = i + 3;
                while p1 < len && is_b64url(bytes[p1]) {
                    p1 += 1;
                }
                if p1 - (i + 3) >= 8 && p1 < len && bytes[p1] == b'.' {
                    let mut p2 = p1 + 1;
                    while p2 < len && is_b64url(bytes[p2]) {
                        p2 += 1;
                    }
                    if p2 - (p1 + 1) >= 8 && p2 < len && bytes[p2] == b'.' {
                        let mut p3 = p2 + 1;
                        while p3 < len && is_b64url(bytes[p3]) {
                            p3 += 1;
                        }
                        if p3 - (p2 + 1) >= 4 {
                            out.push_str("<REDACTED:JWT>");
                            i = p3;
                            continue;
                        }
                    }
                }
            }
            // 6. PEM private key blocks.
            if i + 27 <= len && &bytes[i..i + 11] == b"-----BEGIN " {
                let mut p = i + 11;
                while p < len && (bytes[p].is_ascii_uppercase() || bytes[p] == b' ') {
                    p += 1;
                }
                let marker = "PRIVATE KEY-----";
                if let Some(tail) = input.get(i + 11..p)
                    && tail.ends_with("PRIVATE KEY")
                    && bytes.get(p..p + 5) == Some(b"-----")
                {
                    let mut end = p + 5;
                    if let Some(rest) = input.get(end..)
                        && let Some(end_pos) = rest.find("-----END ")
                        && let Some(after_end) = rest.get(end_pos..)
                        && let Some(close_pos) = after_end.find(marker)
                    {
                        end += end_pos + close_pos + marker.len();
                    }
                    out.push_str("<REDACTED:PEM>");
                    i = end;
                    continue;
                }
            }
            if let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        out
    }

    fn redact_har_json_value(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, val) in map {
                    let low = k.to_ascii_lowercase();
                    if low.contains("password")
                        || low.contains("passwd")
                        || low.contains("secret")
                        || low.contains("token")
                        || low.contains("api_key")
                        || low.contains("apikey")
                        || low.contains("private_key")
                        || low.contains("access_key")
                        || low.contains("credential")
                        || low.contains("authorization")
                        || low.contains("cookie")
                        || low.contains("passphrase")
                        || low.contains("session_id")
                        || low.contains("sessionid")
                        || matches!(low.as_str(), "jwt" | "bearer" | "pin" | "otp" | "totp")
                    {
                        out.insert(k.clone(), Value::String("<REDACTED>".to_string()));
                    } else {
                        out.insert(k.clone(), redact_har_json_value(val));
                    }
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(redact_har_json_value).collect()),
            Value::String(s) => Value::String(scrub_har_text(s)),
            other => other.clone(),
        }
    }

    fn record_har_exchange(req: &WireRequestSpec, resp: &HttpResponse, elapsed_ms: u128) {
        static HAR_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let Some(path) = RECORD_HAR_PATH.get() else {
            return;
        };
        match std::fs::symlink_metadata(path) {
            Ok(meta) if !meta.file_type().is_file() => return,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return,
        }
        let full_url = format!(
            "{}{}",
            req.base_url.trim_end_matches('/'),
            redact_query_url(&req.path_and_query)
        );
        let req_headers: Vec<Value> = req
            .headers
            .iter()
            .map(|(k, v)| {
                let safe_v = if is_sensitive_har_header(k) {
                    "<REDACTED>".to_string()
                } else {
                    scrub_har_text(v)
                };
                serde_json::json!({ "name": k, "value": safe_v })
            })
            .collect();
        let resp_headers: Vec<Value> = resp
            .headers
            .iter()
            .map(|(k, v)| {
                let safe_v = if is_sensitive_har_header(k) {
                    "<REDACTED>".to_string()
                } else {
                    scrub_har_text(v)
                };
                serde_json::json!({ "name": k, "value": safe_v })
            })
            .collect();
        let post_data = if let Some(body) = &req.body {
            let safe = redact_har_json_value(body);
            Some(serde_json::json!({
                "mimeType": "application/json",
                "text": serde_json::to_string(&safe).unwrap_or_default(),
            }))
        } else {
            req.raw_body.as_ref().map(|raw| {
                let mime = req
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("application/octet-stream");
                let mime_low = mime.to_ascii_lowercase();
                let text = if mime_low.contains("multipart") || mime_low.contains("form-urlencoded") {
                    "<REDACTED:FORM_BODY>".to_string()
                } else {
                    scrub_har_text(&String::from_utf8_lossy(&raw[..raw.len().min(65536)]))
                };
                serde_json::json!({ "mimeType": mime, "text": text })
            })
        };
        let resp_mime = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("application/octet-stream");
        let resp_text = if std::str::from_utf8(&resp.body).is_ok() {
            if resp_mime.to_ascii_lowercase().contains("json")
                && let Ok(parsed) = serde_json::from_slice::<Value>(&resp.body)
            {
                let safe = redact_har_json_value(&parsed);
                serde_json::to_string(&safe).unwrap_or_default()
            } else {
                let cap = resp.body.len().min(262_144);
                scrub_har_text(&String::from_utf8_lossy(&resp.body[..cap]))
            }
        } else {
            format!("<binary {} bytes>", resp.body.len())
        };
        let mut req_obj = serde_json::json!({
            "method": req.method,
            "url": full_url,
            "httpVersion": "HTTP/1.1",
            "headers": req_headers,
            "queryString": [],
            "cookies": [],
            "headersSize": -1,
            "bodySize": req.raw_body.as_ref().map_or(-1i64, |b| i64::try_from(b.len()).unwrap_or(-1)),
        });
        if let (Some(pd), Some(map)) = (post_data, req_obj.as_object_mut()) {
            map.insert("postData".to_string(), pd);
        }
        let entry = serde_json::json!({
            "startedDateTime": "1970-01-01T00:00:00.000Z",
            "time": u64::try_from(elapsed_ms).unwrap_or(0),
            "request": req_obj,
            "response": {
                "status": resp.status,
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "headers": resp_headers,
                "cookies": [],
                "content": {
                    "size": resp.body.len(),
                    "mimeType": resp_mime,
                    "text": resp_text,
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": resp.body.len(),
            },
            "cache": {},
            "timings": { "send": 0, "wait": u64::try_from(elapsed_ms).unwrap_or(0), "receive": 0 },
        });

        let mut doc = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .filter(|v| v.pointer("/log/entries").and_then(Value::as_array).is_some())
            .unwrap_or_else(|| {
                serde_json::json!({
                    "log": {
                        "version": "1.2",
                        "creator": { "name": super::CLI_NAME, "version": super::CLI_VERSION },
                        "entries": []
                    }
                })
            });
        if let Some(entries) = doc.pointer_mut("/log/entries").and_then(Value::as_array_mut) {
            entries.push(entry);
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&doc) {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("record.har");
            let pid = std::process::id();
            let seq = HAR_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}");
            let tmp = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
                _ => std::path::PathBuf::from(tmp_name),
            };
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut file) = opts.open(&tmp) {
                #[cfg(unix)]
                let perms_ok = {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))
                        .is_ok()
                };
                #[cfg(not(unix))]
                let perms_ok = true;
                let wrote = perms_ok && std::io::Write::write_all(&mut file, &bytes).is_ok();
                drop(file);
                if !wrote || std::fs::rename(&tmp, path).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
        }
    }

    /// Sends `req`, following up to five redirects. Credentials are dropped when a redirect
    /// leaves the original origin, and https never downgrades to http.
    pub fn execute_http11(
        req: &WireRequestSpec,
        non_idempotent_without_key: bool,
    ) -> Result<HttpResponse, CliError> {
        check_rate_limit_cooldown(super::CLI_NAME)?;
        let origin_of = |url: &str| -> String {
            let rest = url.split_once("://").map_or("", |(_, r)| r);
            let scheme = url.split_once("://").map_or("", |(s, _)| s);
            format!("{scheme}://{}", rest.split('/').next().unwrap_or_default())
        };
        let first_origin = origin_of(&req.base_url);
        let mut current = WireRequestSpec {
            command: req.command,
            method: req.method,
            base_url: req.base_url.clone(),
            path_and_query: req.path_and_query.clone(),
            headers: req.headers.clone(),
            body: req.body.clone(),
            raw_body: req.raw_body.clone(),
        };
        let mut accumulated_cookies = current
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let mut accumulated_set_cookie: Vec<(String, String)> = Vec::new();
        for _ in 0..5 {
            let hop_start = std::time::Instant::now();
            let mut resp = execute_once(&current, non_idempotent_without_key)?;
            record_har_exchange(&current, &resp, hop_start.elapsed().as_millis());
            accumulated_cookies = merge_set_cookies(&accumulated_cookies, &resp.headers);
            accumulated_set_cookie.extend(
                resp.headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                    .cloned(),
            );
            if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                for cookie in accumulated_set_cookie {
                    if !resp.headers.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("set-cookie") && v == &cookie.1
                    }) {
                        resp.headers.push(cookie);
                    }
                }
                return Ok(resp);
            }
            let Some(location) = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.trim().to_string())
            else {
                return Ok(resp);
            };
            let current_origin = origin_of(&current.base_url);
            let (next_origin, path) = if location.starts_with("http://") || location.starts_with("https://") {
                let origin = origin_of(&location);
                let path = location[origin.len()..].to_string();
                (origin, if path.is_empty() { "/".to_string() } else { path })
            } else if location.starts_with('/') {
                (current_origin.clone(), location)
            } else {
                return Ok(resp);
            };
            if current_origin.starts_with("https://") && next_origin.starts_with("http://") {
                return Err(CliError::new(
                    ErrorKind::Network,
                    format!("refusing redirect from https to {next_origin}"),
                )
                .with_retryable(false));
            }
            if next_origin != first_origin {
                current.headers.retain(|(k, _)| {
                    !["authorization", "cookie", "proxy-authorization"]
                        .contains(&k.to_ascii_lowercase().as_str())
                        && !super::REDACT_AUTH_HEADERS
                            .iter()
                            .any(|h| h.eq_ignore_ascii_case(k))
                });
            }
            // 303, and 301/302 after POST, continue as a bodiless GET, as browsers do.
            if resp.status == 303 || (matches!(resp.status, 301 | 302) && current.method == "POST") {
                current.method = "GET";
                current.body = None;
                current.raw_body = None;
                current
                    .headers
                    .retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
            }
            current.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
            if next_origin != first_origin {
                accumulated_cookies.clear();
            } else if !accumulated_cookies.is_empty() {
                current
                    .headers
                    .push(("Cookie".to_string(), accumulated_cookies.clone()));
            }
            current.base_url = next_origin;
            current.path_and_query = path;
        }
        Err(CliError::new(ErrorKind::Network, "too many redirects (more than 5)"))
    }

    fn execute_once(
        req: &WireRequestSpec,
        non_idempotent_without_key: bool,
    ) -> Result<HttpResponse, CliError> {
        let BaseUrl {
            tls,
            host,
            authority: host_header,
            connect_addr,
            prefix: base_prefix,
        } = parse_http_base_url(&req.base_url)?;
        let target = if base_prefix.is_empty() || base_prefix == "/" {
            req.path_and_query.clone()
        } else {
            format!(
                "{}{}",
                base_prefix.trim_end_matches('/'),
                req.path_and_query
            )
        };

        let body_bytes = if let Some(raw) = &req.raw_body {
            raw.clone()
        } else {
            match &req.body {
                Some(v) => serde_json::to_vec(v).map_err(|e| {
                    CliError::new(ErrorKind::Internal, format!("failed to encode request body: {e}"))
                })?,
                None => Vec::new(),
            }
        };

        let addrs: Vec<_> = connect_addr
            .to_socket_addrs()
            .map_err(|e| {
                let mut err = CliError::new(
                    ErrorKind::Network,
                    format!("failed to resolve '{connect_addr}': {e}"),
                );
                if non_idempotent_without_key {
                    err = err.with_retryable(false);
                }
                err
            })?
            .collect();
        let mut connected = Err(std::io::Error::other("no socket address resolved"));
        for addr in &addrs {
            connected = TcpStream::connect_timeout(addr, Duration::from_secs(15));
            if connected.is_ok() {
                break;
            }
        }
        let tcp = connected.map_err(|e| {
            let mut err = CliError::new(
                ErrorKind::Network,
                format!("failed to connect to '{connect_addr}': {e}"),
            );
            if non_idempotent_without_key {
                err = err.with_retryable(false);
            }
            err
        })?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));
        let mut stream: Box<dyn Transport> = if tls {
            Box::new(tls_connect(&host, tcp)?)
        } else {
            Box::new(tcp)
        };

        let mut wire = format!("{} {target} HTTP/1.1\r\n", req.method);
        let has_host = req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
        if !has_host {
            wire.push_str(&format!("Host: {}\r\n", strip_crlf(&host_header)));
        }
        if !req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        {
            wire.push_str("User-Agent: cli-anything/0.1\r\n");
        }
        if !req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("referer"))
        {
            let path = req
                .path_and_query
                .split(['?', '#'])
                .next()
                .unwrap_or("/");
            let origin = format!(
                "{}://{}",
                if tls { "https" } else { "http" },
                strip_crlf(&host_header)
            );
            wire.push_str(&format!(
                "Referer: {}{}\r\n",
                origin,
                if path.starts_with('/') {
                    path.to_string()
                } else {
                    format!("/{path}")
                }
            ));
        }
        if !req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept"))
        {
            wire.push_str("Accept: application/json, text/html;q=0.9, */*;q=0.8\r\n");
        }
        if !req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept-language"))
        {
            wire.push_str("Accept-Language: en\r\n");
        }
        for (k, v) in &req.headers {
            wire.push_str(&format!("{}: {}\r\n", strip_crlf(k), strip_crlf(v)));
        }
        let has_cl = req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
        let sends_length = !body_bytes.is_empty() || matches!(req.method, "POST" | "PUT" | "PATCH");
        if sends_length && !has_cl {
            wire.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        let has_conn = req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
        if !has_conn {
            wire.push_str("Connection: close\r\n");
        }
        if !req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding")) {
            wire.push_str("Accept-Encoding: gzip\r\n");
        }
        wire.push_str("\r\n");

        stream.write_all(wire.as_bytes()).map_err(|e| {
            let mut err = CliError::new(ErrorKind::Network, format!("request write failed: {e}"));
            if non_idempotent_without_key {
                err = err.with_retryable(false);
            }
            err
        })?;
        if !body_bytes.is_empty() {
            stream.write_all(&body_bytes).map_err(|e| {
                let mut err = CliError::new(ErrorKind::Network, format!("body write failed: {e}"));
                if non_idempotent_without_key {
                    err = err.with_retryable(false);
                }
                err
            })?;
        }
        let _ = stream.flush();

        read_http11_response(stream, non_idempotent_without_key)
    }

    fn strip_crlf(s: &str) -> String {
        s.chars().filter(|&c| c != '\r' && c != '\n').collect()
    }

    trait Transport: Read + Write {}
    impl<T: Read + Write> Transport for T {}

    /// Opens TLS 1.2/1.3 against the system trust store (`SSL_CERT_FILE` and `SSL_CERT_DIR` override it).
    fn tls_connect(
        host: &str,
        tcp: TcpStream,
    ) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, CliError> {
        let tls_err = |what: &str, e: String| {
            CliError::new(ErrorKind::Network, format!("TLS {what} failed for '{host}': {e}"))
                .with_retryable(false)
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        if roots.is_empty() {
            return Err(tls_err("setup", "no trusted CA certificates found".to_string())
                .with_hint("Install the system CA bundle or set SSL_CERT_FILE"));
        }
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| tls_err("setup", e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| tls_err("setup", e.to_string()))?;
        let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name)
            .map_err(|e| tls_err("setup", e.to_string()))?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        while stream.conn.is_handshaking() {
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(|e| tls_err("handshake", e.to_string()))?;
        }
        Ok(stream)
    }

    struct BaseUrl {
        tls: bool,
        /// Host without port or IPv6 brackets.
        host: String,
        /// `Host` header value.
        authority: String,
        connect_addr: String,
        prefix: String,
    }

    fn parse_http_base_url(base_url: &str) -> Result<BaseUrl, CliError> {
        let trimmed = base_url.trim();
        let (tls, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(CliError::new(
                ErrorKind::Usage,
                format!("invalid base URL '{trimmed}'; expected http(s)://host[:port]"),
            ));
        };
        let (authority, prefix) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            return Err(CliError::new(
                ErrorKind::Usage,
                format!("missing host in base URL '{trimmed}'"),
            ));
        }
        let default_port = if tls { 443 } else { 80 };
        let has_port = match authority.rfind(']') {
            Some(end) => authority[end..].contains(':'),
            None => authority.contains(':'),
        };
        let (host, connect_addr) = if has_port {
            let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
            (host, authority.to_string())
        } else {
            (authority, format!("{authority}:{default_port}"))
        };
        Ok(BaseUrl {
            tls,
            host: host.trim_matches(['[', ']']).to_string(),
            authority: authority.to_string(),
            connect_addr,
            prefix: prefix.to_string(),
        })
    }

    /// Writes `value` at `name`: an RFC 6901 pointer when it starts with `/`, else a top-level field.
    #[allow(dead_code)]
    pub fn body_set(body: &mut Map<String, Value>, name: &str, value: Value) {
        let Some(pointer) = name.strip_prefix('/') else {
            body.insert(name.to_string(), value);
            return;
        };
        let mut tokens: Vec<String> = pointer
            .split('/')
            .map(|t| t.replace("~1", "/").replace("~0", "~"))
            .collect();
        let Some(leaf) = tokens.pop() else { return };
        let mut target = body;
        for token in tokens {
            let slot = target.entry(token).or_insert_with(|| Value::Object(Map::new()));
            if !slot.is_object() {
                *slot = Value::Object(Map::new());
            }
            match slot.as_object_mut() {
                Some(next) => target = next,
                None => return,
            }
        }
        target.insert(leaf, value);
    }

    #[allow(dead_code)]
    pub fn json_or_string(raw: &str) -> Value {
        serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
    }

    /// Parses a JSON object given inline, as `@path`, or as `-` for stdin.
    #[allow(dead_code)]
    pub fn parse_json_object(flag: &str, raw: &str) -> Result<Map<String, Value>, CliError> {
        let usage = |msg: String| CliError::new(ErrorKind::Usage, format!("{flag}: {msg}"));
        let text = if raw == "-" {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| usage(format!("failed reading stdin: {e}")))?;
            buf
        } else if let Some(path) = raw.strip_prefix('@') {
            fs::read_to_string(path).map_err(|e| usage(format!("failed reading '{path}': {e}")))?
        } else {
            raw.to_string()
        };
        match serde_json::from_str(&text) {
            Ok(Value::Object(map)) => Ok(map),
            Ok(_) => Err(usage("expected a JSON object".to_string())),
            Err(e) => Err(usage(format!("invalid JSON: {e}"))),
        }
    }

    /// Parses a JSON array, or a comma-separated list whose items are JSON scalars or strings.
    #[allow(dead_code)]
    pub fn parse_json_array(flag: &str, raw: &str) -> Result<Value, CliError> {
        if raw.trim_start().starts_with('[') {
            return serde_json::from_str(raw)
                .map_err(|e| CliError::new(ErrorKind::Usage, format!("{flag}: invalid JSON: {e}")));
        }
        Ok(Value::Array(
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(json_or_string)
                .collect(),
        ))
    }

    #[allow(dead_code)]
    pub fn parse_query_string(raw: &str) -> Vec<(String, String)> {
        raw.trim_start_matches('?')
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (k.to_string(), v.to_string())
            })
            .collect()
    }

    /// Expands one multipart field; names ending in `[]` repeat per comma-separated value.
    #[allow(dead_code)]
    pub fn form_values(name: &str, value: &Value) -> Vec<(String, String)> {
        let text = value.as_str().map_or_else(|| value.to_string(), str::to_string);
        if !name.ends_with("[]") {
            return vec![(name.to_string(), text)];
        }
        let is_file = text.starts_with('@');
        text.trim_start_matches('@')
            .split(',')
            .map(|v| {
                let v = if is_file { format!("@{v}") } else { v.to_string() };
                (name.to_string(), v)
            })
            .collect()
    }

    fn read_http11_response(
        stream: Box<dyn Transport>,
        non_idempotent_without_key: bool,
    ) -> Result<HttpResponse, CliError> {
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        let n = reader.read_line(&mut status_line).map_err(|e| {
            let mut err = CliError::new(ErrorKind::Network, format!("failed reading HTTP status: {e}"));
            if non_idempotent_without_key {
                err = err.with_retryable(false);
            }
            err
        })?;
        if n == 0 {
            return Err(CliError::new(ErrorKind::Network, "empty HTTP response from server"));
        }
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                CliError::new(
                    ErrorKind::Network,
                    format!("malformed HTTP status line: '{}'", status_line.trim()),
                )
            })?;

        let mut headers = Vec::new();
        let mut content_len: Option<usize> = None;
        let mut chunked = false;
        loop {
            let mut line = String::new();
            let read_n = reader.read_line(&mut line).map_err(|e| {
                CliError::new(ErrorKind::Network, format!("failed reading HTTP headers: {e}"))
            })?;
            if read_n == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let val = v.trim().to_string();
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = val.parse().ok();
                } else if k.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
                headers.push((k.trim().to_string(), val));
            }
        }

        let body = if chunked {
            read_chunked_body(&mut reader)?
        } else if let Some(len) = content_len {
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).map_err(|e| {
                CliError::new(ErrorKind::Network, format!("failed reading HTTP body: {e}"))
            })?;
            buf
        } else {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf).map_err(|e| {
                CliError::new(ErrorKind::Network, format!("failed reading HTTP body: {e}"))
            })?;
            buf
        };

        let gzipped = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-encoding") && v.trim().eq_ignore_ascii_case("gzip")
        });
        let body = if gzipped && !body.is_empty() {
            let mut out = Vec::new();
            // Bounded so a small compressed reply cannot expand without limit.
            flate2::read::GzDecoder::new(body.as_slice())
                .take(256 * 1024 * 1024)
                .read_to_end(&mut out)
                .map_err(|e| CliError::new(ErrorKind::Network, format!("invalid gzip body: {e}")))?;
            out
        } else {
            body
        };
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }

    fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, CliError> {
        let mut out = Vec::new();
        loop {
            let mut size_line = String::new();
            let n = reader.read_line(&mut size_line).map_err(|e| {
                CliError::new(ErrorKind::Network, format!("failed reading chunk size: {e}"))
            })?;
            if n == 0 {
                break;
            }
            let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(hex_part, 16).map_err(|e| {
                CliError::new(ErrorKind::Network, format!("invalid chunk size '{hex_part}': {e}"))
            })?;
            if size == 0 {
                break;
            }
            let mut chunk = vec![0u8; size];
            reader.read_exact(&mut chunk).map_err(|e| {
                CliError::new(ErrorKind::Network, format!("failed reading chunk payload: {e}"))
            })?;
            out.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
        Ok(out)
    }

    pub fn parse_response_data(status: u16, body: &[u8]) -> Value {
        if body.is_empty() {
            return json!({"ok": true, "status": status});
        }
        if let Ok(parsed) = serde_json::from_slice::<Value>(body) {
            return normalize_listing_json(parsed);
        }
        let text = String::from_utf8_lossy(body);
        if let Some(ssr) = extract_ssr_html_json(&text) {
            return ssr;
        }
        json!({"status": status, "body": text})
    }

    fn extract_ssr_html_json(html: &str) -> Option<Value> {
        if let Some(raw) = script_body_after_marker(html, "__NEXT_DATA__")
            && let Ok(next) = serde_json::from_str::<Value>(raw)
        {
            let page_props = next
                .get("props")
                .and_then(|p| p.get("pageProps"))
                .cloned()
                .unwrap_or(Value::Null);
            if page_props.is_object() || page_props.is_array() {
                let mut out = Map::new();
                if let Some(page) = next.get("page").cloned() {
                    out.insert("page".to_string(), page);
                }
                if let Some(query) = next.get("query").cloned() {
                    out.insert("query".to_string(), query);
                }
                let mut items = listing_array_from_page_props(&page_props).unwrap_or_default();
                merge_runtime_listings(&mut items, extract_listing_json_ld_items(html));
                merge_runtime_listings(&mut items, extract_rsc_listing_cards(html));
                merge_runtime_listings(&mut items, extract_html_listing_cards(html));
                items = prefer_json_ld_detail(html, items);
                if items.is_empty()
                    && let Some(detail) = extract_detail_listing(html)
                {
                    items.push(detail);
                }
                if !items.is_empty() {
                    let items: Vec<Value> = items.into_iter().map(normalize_listing_record).collect();
                    let total = page_props
                        .get("listingCounter")
                        .cloned()
                        .or_else(|| page_props.get("total").cloned())
                        .unwrap_or_else(|| json!(items.len()));
                    if items.len() == 1 {
                        out.insert("item".to_string(), items[0].clone());
                    }
                    out.insert("items".to_string(), Value::Array(items));
                    out.insert("total".to_string(), total);
                }
                out.insert("pageProps".to_string(), page_props);
                return Some(Value::Object(out));
            }
        }
        let mut items = extract_listing_json_ld_items(html);
        merge_runtime_listings(&mut items, extract_rsc_listing_cards(html));
        merge_runtime_listings(&mut items, extract_html_listing_cards(html));
        items = prefer_json_ld_detail(html, items);
        if items.is_empty()
            && let Some(detail) = extract_detail_listing(html)
        {
            items.push(detail);
        }
        if items.is_empty() {
            extract_html_document_json(html)
        } else {
            let items: Vec<Value> = items.into_iter().map(normalize_listing_record).collect();
            let mut out = Map::new();
            if items.len() == 1 {
                out.insert("item".to_string(), items[0].clone());
            }
            out.insert("total".to_string(), json!(items.len()));
            out.insert("items".to_string(), Value::Array(items));
            Some(Value::Object(out))
        }
    }

    fn strip_html_tags(raw: &str) -> String {
        let mut out = String::new();
        let mut in_tag = false;
        for ch in raw.chars() {
            match ch {
                '<' => in_tag = true,
                '>' => in_tag = false,
                _ if !in_tag => out.push(ch),
                _ => {}
            }
        }
        out.replace("&amp;", "&")
            .replace("&nbsp;", " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn extract_html_document_json(html: &str) -> Option<Value> {
        let lower = html.to_ascii_lowercase();
        if !lower.contains("<table") && !lower.contains("<dl") && !lower.contains("comment") {
            return None;
        }
        let mut fields = Map::new();
        let mut items = Vec::new();
        let mut comments = Vec::new();
        // Key/value detail rows: <tr><th>Label</th><td>Value</td></tr>
        let mut rest = html;
        while let Some(tr) = rest.to_ascii_lowercase().find("<tr") {
            rest = rest.get(tr..).unwrap_or("");
            let Some(end) = rest.to_ascii_lowercase().find("</tr>") else { break };
            let row = rest.get(..end).unwrap_or("");
            rest = rest.get(end + 5..).unwrap_or("");
            let row_lower = row.to_ascii_lowercase();
            if let (Some(th), Some(td)) = (row_lower.find("<th"), row_lower.find("<td"))
                && th < td
            {
                let key = strip_html_tags(row.get(th..td).unwrap_or(""))
                    .trim_end_matches(':')
                    .trim()
                    .to_string();
                let value = strip_html_tags(row.get(td..).unwrap_or(""));
                if !key.is_empty() && !value.is_empty() && key.len() <= 80 {
                    fields.insert(key, Value::String(value));
                }
            }
        }
        if let Some(table_idx) = lower.find("<thead") {
            let table = html.get(table_idx..).unwrap_or("");
            let headers: Vec<String> = table
                .split("</th>")
                .take(16)
                .map(strip_html_tags)
                .filter(|h| !h.is_empty() && h.len() < 40)
                .collect();
            if headers.len() >= 2
                && let Some(body_idx) = table.to_ascii_lowercase().find("<tbody").or(Some(0))
            {
                let body = table.get(body_idx..).unwrap_or(table);
                for row in body.split("</tr>").take(80) {
                    if !row.to_ascii_lowercase().contains("<td") {
                        continue;
                    }
                    let cells: Vec<String> = row
                        .split("</td>")
                        .map(strip_html_tags)
                        .filter(|c| !c.is_empty())
                        .collect();
                    if cells.len() < 2 {
                        continue;
                    }
                    let mut rec = Map::new();
                    for (i, header) in headers.iter().enumerate() {
                        if let Some(value) = cells.get(i) {
                            rec.insert(header.clone(), Value::String(value.clone()));
                        }
                    }
                    if !rec.is_empty() {
                        items.push(Value::Object(rec));
                    }
                }
            }
        }
        for marker in ["comment-header", "article-content", "id=\"comment-"] {
            if html.contains(marker) {
                comments.push(json!({"present": true, "marker": marker}));
                break;
            }
        }
        if fields.is_empty() && items.is_empty() && comments.is_empty() {
            return None;
        }
        let mut out = Map::new();
        if !fields.is_empty() {
            out.insert("fields".to_string(), Value::Object(fields));
        }
        if !items.is_empty() {
            out.insert("total".to_string(), json!(items.len()));
            out.insert("items".to_string(), Value::Array(items));
        }
        if !comments.is_empty() {
            out.insert("comments".to_string(), Value::Array(comments));
        }
        Some(Value::Object(out))
    }

    fn normalize_listing_json(value: Value) -> Value {
        if let Some(items) = listing_array_from_json(&value) {
            let items: Vec<Value> = items.into_iter().map(normalize_listing_record).collect();
            let mut out = match value {
                Value::Object(map) => map,
                other => {
                    let mut map = Map::new();
                    map.insert("data".to_string(), other);
                    map
                }
            };
            let total = out
                .get("total")
                .cloned()
                .or_else(|| out.get("listingCounter").cloned())
                .unwrap_or_else(|| json!(items.len()));
            out.insert("items".to_string(), Value::Array(items.clone()));
            out.insert("total".to_string(), total);
            if items.len() == 1 {
                out.insert("item".to_string(), items[0].clone());
            }
            return Value::Object(out);
        }
        if value.as_object().is_some_and(looks_like_listing_object) {
            let item = normalize_listing_record(value);
            return json!({"item": item, "items": [item], "total": 1});
        }
        value
    }

    fn listing_array_from_json(value: &Value) -> Option<Vec<Value>> {
        if let Some(arr) = value.as_array()
            && listing_array_is_usable(arr)
        {
            return Some(arr.clone());
        }
        listing_array_from_page_props(value).or_else(|| find_nested_listing_array(value, 0))
    }

    fn looks_like_listing_object(obj: &Map<String, Value>) -> bool {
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
                    || obj
                        .get("url")
                        .or_else(|| obj.get("href"))
                        .and_then(Value::as_str)
                        .is_some_and(looks_like_listing_url)))
            || (obj.contains_key("name")
                && (obj.contains_key("image") || obj.contains_key("offers") || obj.contains_key("price")))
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

    fn normalize_listing_record(mut item: Value) -> Value {
        let Some(map) = item.as_object_mut() else {
            return item;
        };
        if !map.contains_key("url")
            && let Some(url) = map.get("href").or_else(|| map.get("listing_url")).cloned()
        {
            map.insert("url".to_string(), url);
        }
        if let Some(attrs) = map.get("attributes").and_then(Value::as_object).cloned() {
            for key in ["price", "bedrooms", "bathrooms", "area_size", "area_size_formatted"] {
                if !map.contains_key(key)
                    && let Some(v) = attrs.get(key).cloned()
                {
                    map.insert(key.to_string(), v);
                }
            }
        }
        if let Some(offers) = map.get("offers").cloned()
            && !map.contains_key("price")
            && let Some(price) = offers.get("price").cloned()
        {
            map.insert("price".to_string(), price);
        }
        let images = collect_media_urls(map);
        if !images.is_empty() {
            map.insert(
                "images".to_string(),
                Value::Array(images.into_iter().map(Value::String).collect()),
            );
        }
        if !map.contains_key("image_alt")
            && let Some(alt) = map
                .get("alt")
                .or_else(|| map.get("caption"))
                .cloned()
        {
            map.insert("image_alt".to_string(), alt);
        }
        if !map.contains_key("image_alt")
            && let Some(photos) = map.get("photos").and_then(Value::as_array)
        {
            for photo in photos {
                if let Some(caption) = photo
                    .get("caption")
                    .or_else(|| photo.get("alt"))
                    .or_else(|| photo.get("title"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    map.insert("image_alt".to_string(), Value::String(caption.to_string()));
                    break;
                }
            }
        }
        item
    }

    fn collect_media_urls(map: &Map<String, Value>) -> Vec<String> {
        let mut urls = Vec::new();
        for key in [
            "images",
            "photos",
            "thumbnails",
            "floorplans",
            "floor_plans",
            "image",
            "photo_url",
            "photo",
        ] {
            collect_media_value(map.get(key), &mut urls);
        }
        urls.truncate(40);
        urls
    }

    fn collect_media_value(val: Option<&Value>, out: &mut Vec<String>) {
        let Some(val) = val else {
            return;
        };
        match val {
            Value::String(s) if looks_like_media_url(s) && !out.iter().any(|u| u == s) => {
                out.push(s.clone());
            }
            Value::Array(arr) => {
                for item in arr {
                    collect_media_value(Some(item), out);
                }
            }
            Value::Object(map) => {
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

    fn listing_url_path(raw: &str) -> Option<String> {
        let path = if let Some(idx) = raw.find("://") {
            raw.get(idx + 3..)
                .and_then(|rest| rest.find('/').map(|p| rest.get(p..).unwrap_or("/")))
                .unwrap_or("/")
        } else {
            raw
        };
        let path = path.split(['?', '#']).next().unwrap_or(path);
        if path.is_empty() {
            None
        } else {
            Some(path.to_string())
        }
    }

    fn listing_urls_match(left: Option<&str>, right: Option<&str>) -> bool {
        match (left, right) {
            (Some(a), Some(b)) if a == b => true,
            (Some(a), Some(b)) => listing_url_path(a) == listing_url_path(b) && listing_url_path(a).is_some(),
            _ => false,
        }
    }

    fn merge_runtime_listings(dst: &mut Vec<Value>, extra: Vec<Value>) {
        for item in extra {
            let key = item
                .get("url")
                .or_else(|| item.get("href"))
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some(key) = key
                && let Some(existing) = dst.iter_mut().find(|cur| {
                    listing_urls_match(cur.get("url").and_then(Value::as_str), Some(key.as_str()))
                        || listing_urls_match(cur.get("href").and_then(Value::as_str), Some(key.as_str()))
                })
            {
                if let (Some(dst_map), Some(src_map)) = (existing.as_object_mut(), item.as_object()) {
                    for (k, v) in src_map {
                        dst_map.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
                continue;
            }
            dst.push(item);
        }
    }

    fn extract_html_listing_cards(html: &str) -> Vec<Value> {
        let mut items = Vec::new();
        let mut rest = html;
        while let Some(idx) = rest.find("href=\"") {
            let after = rest.get(idx + 6..).unwrap_or("");
            let Some(end) = after.find('"') else {
                break;
            };
            let href = after.get(..end).unwrap_or("").trim();
            if looks_like_listing_url(href) {
                let window_start = idx.saturating_sub(900);
                let window = rest.get(window_start..).unwrap_or(rest);
                let window = window.get(..window.len().min(1800)).unwrap_or(window);
                let mut rec = Map::new();
                rec.insert("url".to_string(), Value::String(href.to_string()));
                let mut found_image = false;
                if let Some(src_idx) = window.find("src=\"") {
                    let src_after = window.get(src_idx + 5..).unwrap_or("");
                    if let Some(src_end) = src_after.find('"') {
                        let src = src_after.get(..src_end).unwrap_or("");
                        if looks_like_media_url(src) {
                            rec.insert("image".to_string(), Value::String(src.to_string()));
                            found_image = true;
                        }
                    }
                }
                if !found_image {
                    rest = after.get(end + 1..).unwrap_or("");
                    continue;
                }
                if let Some(alt_idx) = window.find("alt=\"") {
                    let alt_after = window.get(alt_idx + 5..).unwrap_or("");
                    if let Some(alt_end) = alt_after.find('"') {
                        let alt = alt_after.get(..alt_end).unwrap_or("");
                        if !alt.is_empty() {
                            rec.insert("image_alt".to_string(), Value::String(alt.to_string()));
                            rec.insert("name".to_string(), Value::String(alt.to_string()));
                        }
                    }
                }
                items.push(normalize_listing_record(Value::Object(rec)));
            }
            rest = after.get(end + 1..).unwrap_or("");
            if items.len() >= 50 {
                break;
            }
        }
        items
    }

    fn extract_rsc_listing_cards(html: &str) -> Vec<Value> {
        let mut items = Vec::new();
        let mut rest = html;
        while let Some(idx) = rest.find("\"href\":\"/") {
            let window = rest.get(idx.saturating_sub(240)..).unwrap_or(rest);
            if let Some(start) = window.rfind('{')
                && let Some(obj) = parse_json_object_prefix(window.get(start..).unwrap_or(""))
                && obj.as_object().is_some_and(looks_like_listing_object)
            {
                items.push(obj);
            }
            rest = rest.get(idx + 8..).unwrap_or("");
            if items.len() >= 50 {
                break;
            }
        }
        items
    }

    fn parse_json_object_prefix(source: &str) -> Option<Value> {
        let bytes = source.as_bytes();
        if bytes.first().copied() != Some(b'{') {
            return None;
        }
        let mut depth = 0i32;
        let mut in_str = false;
        let mut escape = false;
        for (idx, b) in bytes.iter().enumerate() {
            if in_str {
                if escape {
                    escape = false;
                } else if *b == b'\\' {
                    escape = true;
                } else if *b == b'"' {
                    in_str = false;
                }
                continue;
            }
            match *b {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return serde_json::from_str(source.get(..=idx)?).ok();
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn prefer_json_ld_detail(html: &str, items: Vec<Value>) -> Vec<Value> {
        if items.len() > 1 {
            return items;
        }
        let mut rest = html;
        while let Some(idx) = rest.find("application/ld+json") {
            let after = rest.get(idx..).unwrap_or("");
            let Some(gt) = after.find('>') else {
                break;
            };
            let body = after.get(gt + 1..).unwrap_or("");
            let Some(end) = body.find("</script>") else {
                break;
            };
            if let Ok(val) = serde_json::from_str::<Value>(body.get(..end).unwrap_or("").trim())
                && let Some(found) = find_detail_json_ld(&val)
            {
                return vec![normalize_listing_record(found)];
            }
            rest = body.get(end + 9..).unwrap_or("");
        }
        items
    }

    fn extract_detail_listing(html: &str) -> Option<Value> {
        let mut rest = html;
        while let Some(idx) = rest.find("application/ld+json") {
            let after = rest.get(idx..).unwrap_or("");
            let Some(gt) = after.find('>') else {
                break;
            };
            let body = after.get(gt + 1..).unwrap_or("");
            let Some(end) = body.find("</script>") else {
                break;
            };
            if let Ok(val) = serde_json::from_str::<Value>(body.get(..end).unwrap_or("").trim())
                && let Some(found) = find_detail_json_ld(&val)
            {
                return Some(found);
            }
            rest = body.get(end + 9..).unwrap_or("");
        }
        extract_open_graph_listing(html)
    }

    fn find_detail_json_ld(val: &Value) -> Option<Value> {
        match val {
            Value::Object(map) => {
                let ty = json_ld_type_name(map.get("@type"));
                if matches!(
                    ty.as_deref(),
                    Some("RealEstateListing" | "Product" | "Apartment" | "House" | "Offer")
                ) {
                    return Some(val.clone());
                }
                map.get("@graph").and_then(find_detail_json_ld)
            }
            Value::Array(arr) => arr.iter().find_map(find_detail_json_ld),
            _ => None,
        }
    }

    fn extract_open_graph_listing(html: &str) -> Option<Value> {
        let title = meta_content(html, "og:title")?;
        let mut rec = Map::new();
        rec.insert("title".to_string(), Value::String(title));
        if let Some(desc) = meta_content(html, "og:description") {
            rec.insert("description".to_string(), Value::String(desc));
        }
        if let Some(url) = meta_content(html, "og:url") {
            rec.insert("url".to_string(), Value::String(url));
        }
        if let Some(img) = meta_content(html, "og:image") {
            rec.insert("image".to_string(), Value::String(img));
        }
        Some(Value::Object(rec))
    }

    fn meta_content(html: &str, key: &str) -> Option<String> {
        let needle = format!("property=\"{key}\"");
        let idx = html.find(&needle).or_else(|| html.find(&format!("name=\"{key}\"")))?;
        let after = html.get(idx..)?;
        let cidx = after.find("content=\"")?;
        let rest = after.get(cidx + 9..)?;
        let end = rest.find('"')?;
        let val = rest.get(..end)?.trim();
        if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        }
    }

    fn emit_kitty_images(val: &Value) -> Result<(), CliError> {
        let mut photos = Vec::new();
        collect_photo_refs(val, &mut photos);
        photos.truncate(12);
        for (url, alt) in photos {
            if !alt.is_empty() {
                println!("image_alt: {alt}");
            }
            println!("image: {url}");
            match fetch_image_bytes(&url) {
                Ok(bytes) => {
                    if let Some(seq) = kitty_graphics_sequence(&bytes) {
                        print!("{seq}");
                        let _ = std::io::stdout().flush();
                        println!();
                    }
                }
                Err(err) => {
                    eprintln!("warning: could not fetch listing photo {url}: {}", err.message);
                }
            }
        }
        Ok(())
    }

    fn collect_photo_refs(val: &Value, out: &mut Vec<(String, String)>) {
        match val {
            Value::Object(map) => {
                let alt = map
                    .get("image_alt")
                    .or_else(|| map.get("alt"))
                    .or_else(|| map.get("title"))
                    .or_else(|| map.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if let Some(images) = map.get("images").and_then(Value::as_array) {
                    for item in images {
                        if let Some(url) = item.as_str() {
                            push_photo_ref(out, url, &alt);
                        }
                    }
                }
                if let Some(url) = map.get("image").and_then(Value::as_str) {
                    push_photo_ref(out, url, &alt);
                }
                if let Some(url) = map.get("photo_url").and_then(Value::as_str) {
                    push_photo_ref(out, url, &alt);
                }
                if let Some(photos) = map.get("photos").and_then(Value::as_array) {
                    for photo in photos {
                        let photo_alt = photo
                            .get("caption")
                            .or_else(|| photo.get("alt"))
                            .or_else(|| photo.get("title"))
                            .and_then(Value::as_str)
                            .unwrap_or(alt.as_str());
                        if let Some(url) = photo.as_str().or_else(|| photo.get("url").and_then(Value::as_str)) {
                            push_photo_ref(out, url, photo_alt);
                        }
                    }
                }
                for (k, v) in map {
                    if k != "images" && k != "image" && k != "photo_url" && k != "photos" {
                        collect_photo_refs(v, out);
                    }
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    collect_photo_refs(item, out);
                }
            }
            _ => {}
        }
    }

    fn push_photo_ref(out: &mut Vec<(String, String)>, url: &str, alt: &str) {
        if url.is_empty() || out.iter().any(|(existing, _)| existing == url) {
            return;
        }
        out.push((url.to_string(), alt.to_string()));
    }

    fn fetch_image_bytes(url: &str) -> Result<Vec<u8>, CliError> {
        let absolute = if url.starts_with("http://") || url.starts_with("https://") {
            url.to_string()
        } else if url.starts_with('/') {
            format!("{}{url}", super::DEFAULT_BASE_URL.trim_end_matches('/'))
        } else {
            return Err(CliError::new(ErrorKind::Usage, format!("unsupported image URL '{url}'")));
        };
        let origin_end = absolute
            .find("://")
            .and_then(|idx| absolute.get(idx + 3..).and_then(|rest| rest.find('/').map(|p| idx + 3 + p)))
            .unwrap_or(absolute.len());
        let base = absolute.get(..origin_end).unwrap_or(&absolute).to_string();
        let path = absolute.get(origin_end..).unwrap_or("/").to_string();
        let req = WireRequestSpec {
            command: "images",
            method: "GET",
            base_url: base,
            path_and_query: if path.is_empty() { "/".to_string() } else { path },
            headers: vec![
                (
                    "Accept".to_string(),
                    "image/png,image/jpeg,image/*;q=0.8".to_string(),
                ),
            ],
            body: None,
            raw_body: None,
        };
        let resp = execute_http11(&req, false)?;
        if !(200..300).contains(&resp.status) {
            return Err(CliError::new(
                ErrorKind::Network,
                format!("image fetch HTTP {}", resp.status),
            ));
        }
        if resp.body.len() > 2_097_152 {
            return Err(CliError::new(ErrorKind::Network, "image exceeds 2 MiB cap"));
        }
        Ok(resp.body)
    }

    fn kitty_graphics_sequence(bytes: &[u8]) -> Option<String> {
        if bytes.starts_with(&[0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n']) {
            return Some(kitty_transmit(bytes, "f=100,a=T,t=d"));
        }
        if bytes.len() >= 3 && bytes[0] == 0xff && bytes[1] == 0xd8 && bytes[2] == 0xff {
            let mut decoder = jpeg_decoder::Decoder::new(Cursor::new(bytes));
            let pixels = decoder.decode().ok()?;
            let info = decoder.info()?;
            let rgb = match info.pixel_format {
                jpeg_decoder::PixelFormat::RGB24 => pixels,
                jpeg_decoder::PixelFormat::L8 => pixels.iter().flat_map(|g| [*g, *g, *g]).collect(),
                _ => return None,
            };
            let control = format!("f=24,s={},v={},a=T,t=d", info.width, info.height);
            return Some(kitty_transmit(&rgb, &control));
        }
        if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
            let mut decoder = image_webp::WebPDecoder::new(Cursor::new(bytes)).ok()?;
            let (width, height) = decoder.dimensions();
            let size = decoder.output_buffer_size()?;
            let mut buf = vec![0u8; size];
            decoder.read_image(&mut buf).ok()?;
            let rgb = if decoder.has_alpha() {
                buf.as_chunks::<4>()
                    .0
                    .iter()
                    .flat_map(|px| [px[0], px[1], px[2]])
                    .collect::<Vec<u8>>()
            } else {
                buf
            };
            let control = format!("f=24,s={width},v={height},a=T,t=d");
            return Some(kitty_transmit(&rgb, &control));
        }
        None
    }

    fn kitty_transmit(data: &[u8], control: &str) -> String {
        let encoded = base64_encode(data);
        let chunks: Vec<&str> = encoded
            .as_bytes()
            .chunks(4096)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect();
        let mut out = String::new();
        for (idx, chunk) in chunks.iter().enumerate() {
            let more = if idx + 1 == chunks.len() { 0 } else { 1 };
            if idx == 0 {
                out.push_str(&format!("\x1b_G{control},m={more};{chunk}\x1b\\"));
            } else {
                out.push_str(&format!("\x1b_Gm={more};{chunk}\x1b\\"));
            }
        }
        out
    }

    fn script_body_after_marker<'a>(html: &'a str, marker: &str) -> Option<&'a str> {
        let idx = html.find(marker)?;
        let after = html.get(idx..)?;
        let gt = after.find('>')?;
        let body = after.get(gt + 1..)?;
        let end = body.find("</script>")?;
        Some(body.get(..end)?.trim())
    }

    fn listing_array_from_page_props(page_props: &Value) -> Option<Vec<Value>> {
        const KEYS: &[&str] = &[
            "listings", "items", "results", "properties", "records", "hits", "data",
        ];
        let obj = page_props.as_object()?;
        for key in KEYS {
            if let Some(arr) = obj.get(*key).and_then(Value::as_array)
                && listing_array_is_usable(arr)
            {
                return Some(arr.clone());
            }
        }
        find_nested_listing_array(page_props, 0)
    }

    fn listing_array_is_usable(arr: &[Value]) -> bool {
        arr.iter().any(looks_like_listing_record)
    }

    fn looks_like_listing_record(val: &Value) -> bool {
        let Some(obj) = val.as_object() else {
            return false;
        };
        looks_like_listing_object(obj)
    }

    fn find_nested_listing_array(val: &Value, depth: usize) -> Option<Vec<Value>> {
        if depth > 6 {
            return None;
        }
        match val {
            Value::Array(arr) if listing_array_is_usable(arr) => Some(arr.clone()),
            Value::Object(map) => {
                let mut best: Option<Vec<Value>> = None;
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
            Value::Array(arr) => {
                let mut best: Option<Vec<Value>> = None;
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

    fn extract_listing_json_ld_items(html: &str) -> Vec<Value> {
        let mut items = Vec::new();
        let mut rest = html;
        while let Some(idx) = rest.find("application/ld+json") {
            let after = rest.get(idx..).unwrap_or("");
            let Some(gt) = after.find('>') else {
                break;
            };
            let body = after.get(gt + 1..).unwrap_or("");
            let Some(end) = body.find("</script>") else {
                break;
            };
            if let Ok(val) = serde_json::from_str::<Value>(body.get(..end).unwrap_or("").trim()) {
                collect_listing_json_ld_items(&val, &mut items);
            }
            rest = body.get(end + 9..).unwrap_or("");
            if items.len() >= 50 {
                items.truncate(50);
                break;
            }
        }
        items
    }

    fn collect_listing_json_ld_items(val: &Value, out: &mut Vec<Value>) {
        match val {
            Value::Object(map) => {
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
            Value::Array(arr) => {
                for item in arr {
                    collect_listing_json_ld_items(item, out);
                }
            }
            _ => {}
        }
    }

    fn collect_item_list_entries(val: &Value, out: &mut Vec<Value>) {
        match val {
            Value::Array(arr) => {
                for item in arr {
                    collect_item_list_entries(item, out);
                }
            }
            Value::Object(map) => {
                if let Some(list) = map.get("itemListElement") {
                    collect_item_list_entries(list, out);
                    return;
                }
                let url = map
                    .get("url")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        map.get("item").and_then(|item| {
                            item.as_str()
                                .or_else(|| item.get("url").and_then(Value::as_str))
                        })
                    })
                    .unwrap_or("");
                let lower = url.to_ascii_lowercase();
                if !(lower.contains("/listing/")
                    || lower.contains("/property/")
                    || lower.contains("/rent")
                    || lower.contains("/sale"))
                {
                    return;
                }
                let mut rec = Map::new();
                if let Some(name) = map.get("name").cloned() {
                    rec.insert("name".to_string(), name);
                }
                rec.insert("url".to_string(), Value::String(url.to_string()));
                if let Some(pos) = map.get("position").cloned() {
                    rec.insert("position".to_string(), pos);
                }
                if let Some(price) = map.get("price").cloned() {
                    rec.insert("price".to_string(), price);
                }
                if let Some(image) = map.get("image").cloned() {
                    rec.insert("image".to_string(), image);
                }
                out.push(Value::Object(rec));
            }
            _ => {}
        }
    }

    fn json_ld_type_name(val: Option<&Value>) -> Option<String> {
        match val? {
            Value::String(s) if !s.is_empty() => Some(s.clone()),
            Value::Array(arr) => arr.iter().find_map(|v| v.as_str().map(str::to_string)),
            _ => None,
        }
    }

    fn response_looks_like_bot_challenge(resp: &HttpResponse) -> bool {
        let text = String::from_utf8_lossy(&resp.body);
        let mut sample_len = text.len().min(8192);
        while sample_len > 0 && !text.is_char_boundary(sample_len) {
            sample_len -= 1;
        }
        let prefix = text.get(..sample_len).unwrap_or("").to_ascii_lowercase();
        let markers = [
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
        if markers.iter().any(|m| prefix.contains(m)) {
            // Successful SSR listing pages may include CDN challenge scripts after the payload.
            if (200..=299).contains(&resp.status)
                && extract_ssr_html_json(&text).is_some_and(|v| {
                    v.get("items")
                        .and_then(Value::as_array)
                        .is_some_and(|items| !items.is_empty())
                })
            {
                return false;
            }
            return true;
        }
        let ctype = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default();
        (resp.status == 403 || resp.status == 429)
            && (ctype.contains("text/html")
                || prefix.contains("<html")
                || prefix.contains("<!doctype html"))
    }

    pub fn map_http_status_error(resp: &HttpResponse) -> Option<CliError> {
        if response_looks_like_bot_challenge(resp) {
            return Some(
                CliError::new(
                    ErrorKind::BotChallengeRequired,
                    format!(
                        "HTTP {} from server presented a CAPTCHA or anti-bot challenge",
                        resp.status
                    ),
                )
                .with_hint(
                    "This CLI never bypasses CAPTCHAs or anti-bot checks; retry with an authorized session cookie or a reachable public page",
                ),
            );
        }
        if (200..=299).contains(&resp.status) {
            return None;
        }
        let snippet: String = match std::str::from_utf8(&resp.body) {
            Ok(text) if !text.contains('\0') => text.chars().take(240).collect(),
            _ => {
                let ctype = resp
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map_or("unknown type", |(_, v)| v.as_str());
                format!("({} bytes of binary {ctype})", resp.body.len())
            }
        };
        let kind = match resp.status {
            400 | 422 => ErrorKind::Usage,
            401 | 403 => ErrorKind::Auth,
            404 => ErrorKind::NotFound,
            409 | 412 => ErrorKind::Conflict,
            429 => ErrorKind::RateLimit,
            500..=599 => ErrorKind::Internal,
            _ => ErrorKind::Usage,
        };
        let mut err = CliError::new(
            kind,
            match snippet.trim() {
                "" => format!("HTTP {} from server", resp.status),
                text => format!("HTTP {} from server: {text}", resp.status),
            },
        );
        if kind == ErrorKind::Auth && super::PRIMARY_AUTH_SCHEME == "password_login" {
            err = err.with_hint(format!(
                "Run `{} auth login`; if you are logged in, the session expired or lacks access",
                super::CLI_NAME
            ));
        }
        if resp.status == 429 {
            let ra_opt = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
                .map(|(_, v)| v.trim().to_string());
            let retry_after_secs = ra_opt
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&n| n > 0)
                .unwrap_or(60);
            record_rate_limit_cooldown(super::CLI_NAME, retry_after_secs);
            let mut details = Map::new();
            if let Some(ra) = ra_opt {
                details.insert("retry_after".to_string(), Value::String(ra));
            }
            details.insert(
                "retry_after_secs".to_string(),
                Value::Number(retry_after_secs.into()),
            );
            err = err.with_details(Value::Object(details));
        }
        Some(err)
    }

    static RNG_COUNTER: AtomicU64 = AtomicU64::new(0);

    pub fn now_epoch_secs() -> u64 {
        if let Ok(val) = std::env::var(super::TEST_CLOCK_ENV)
            && let Ok(parsed) = val.trim().parse::<u64>()
        {
            return parsed;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn next_deterministic_u64() -> u64 {
        let seq = RNG_COUNTER.fetch_add(1, Ordering::Relaxed);
        let seed = if let Ok(val) = std::env::var(super::TEST_RNG_SEED_ENV)
            && let Ok(parsed) = val.trim().parse::<u64>()
        {
            parsed.wrapping_add(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        } else {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            nanos ^ (u64::from(std::process::id()) << 32) ^ seq
        };
        splitmix64(seed)
    }

    fn splitmix64(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^ (x >> 31)
    }

    pub fn deterministic_id(prefix: &str) -> String {
        let ts = now_epoch_secs();
        let rnd = next_deterministic_u64();
        format!("{prefix}_{ts}_{rnd:016x}")
    }

    fn xdg_config_dir(cli_name: &str) -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg.trim()).join(cli_name);
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home.trim()).join(".config").join(cli_name);
        }
        std::env::temp_dir().join(format!("{cli_name}-config"))
    }

    fn xdg_cache_dir(cli_name: &str) -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg.trim()).join(cli_name);
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home.trim()).join(".cache").join(cli_name);
        }
        std::env::temp_dir().join(format!("{cli_name}-cache"))
    }

    fn set_file_mode_600(path: &Path) -> Result<(), CliError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                CliError::new(
                    ErrorKind::Internal,
                    format!("failed to chmod 600 '{}': {e}", path.display()),
                )
            })?;
        }
        #[cfg(not(unix))]
        {
            let _ = path;
        }
        Ok(())
    }

    pub fn write_atomic_secure(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                CliError::new(
                    ErrorKind::Internal,
                    format!("failed to create directory '{}': {e}", parent.display()),
                )
            })?;
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "tmp".to_string());
        let tmp_path = parent.join(format!(
            ".{file_name}.tmp.{}.{:016x}",
            std::process::id(),
            next_deterministic_u64()
        ));
        {
            let mut options = OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut f = options
                .open(&tmp_path)
                .map_err(|e| {
                    CliError::new(
                        ErrorKind::Internal,
                        format!("failed to create temp file '{}': {e}", tmp_path.display()),
                    )
                })?;
            f.write_all(bytes).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                CliError::new(
                    ErrorKind::Internal,
                    format!("failed to write temp file '{}': {e}", tmp_path.display()),
                )
            })?;
            let _ = f.sync_all();
        }
        set_file_mode_600(&tmp_path)?;
        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            CliError::new(
                ErrorKind::Internal,
                format!("failed to atomically rename '{}': {e}", path.display()),
            )
        })?;
        Ok(())
    }

    struct AuthLock {
        path: PathBuf,
    }

    impl AuthLock {
        fn acquire(dir: &Path) -> Result<Self, CliError> {
            fs::create_dir_all(dir).map_err(|e| {
                CliError::new(
                    ErrorKind::Internal,
                    format!("failed to create auth dir '{}': {e}", dir.display()),
                )
            })?;
            let lock_path = dir.join(".auth.lock");
            for attempt in 0..50u32 {
                match OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&lock_path)
                {
                    Ok(mut f) => {
                        let _ = writeln!(f, "{}", std::process::id());
                        let _ = set_file_mode_600(&lock_path);
                        return Ok(Self { path: lock_path });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        if let Ok(meta) = fs::metadata(&lock_path)
                            && let Ok(modified) = meta.modified()
                            && modified.elapsed().is_ok_and(|d| d > Duration::from_secs(30))
                        {
                            let _ = fs::remove_file(&lock_path);
                            continue;
                        }
                        if attempt < 49 {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                    }
                    Err(e) => {
                        return Err(CliError::new(
                            ErrorKind::Internal,
                            format!("failed acquiring auth lock '{}': {e}", lock_path.display()),
                        ));
                    }
                }
            }
            Err(CliError::new(
                ErrorKind::Conflict,
                format!("timed out waiting for auth lock '{}'", lock_path.display()),
            ))
        }
    }

    impl Drop for AuthLock {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn read_auth_doc(path: &Path) -> Value {
        fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({"active_profile": "default", "profiles": {}}))
    }

    pub fn auth_store_save(
        cli_name: &str,
        profile: &str,
        token: &str,
        auth_kind: &str,
    ) -> Result<(), CliError> {
        auth_store_save_entry(
            cli_name,
            profile,
            json!({
                "token": token,
                "auth_kind": auth_kind,
            }),
        )
    }

    pub fn auth_store_save_entry(
        cli_name: &str,
        profile: &str,
        entry: Value,
    ) -> Result<(), CliError> {
        let dir = xdg_config_dir(cli_name);
        let _lock = AuthLock::acquire(&dir)?;
        let auth_path = dir.join("auth.json");
        let mut doc = read_auth_doc(&auth_path);
        if let Some(obj) = doc.as_object_mut() {
            obj.insert(
                "active_profile".to_string(),
                Value::String(profile.to_string()),
            );
            let profiles = obj
                .entry("profiles".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if !profiles.is_object() {
                *profiles = Value::Object(Map::new());
            }
            if let Some(pmap) = profiles.as_object_mut() {
                pmap.insert(profile.to_string(), entry);
            }
        }
        let encoded = serde_json::to_vec_pretty(&doc).map_err(|e| {
            CliError::new(ErrorKind::Internal, format!("failed to encode auth store: {e}"))
        })?;
        write_atomic_secure(&auth_path, &encoded)
    }

    /// Stored entry of `profile`, or of the active profile.
    #[allow(dead_code)]
    pub fn auth_store_entry(cli_name: &str, profile: Option<&str>) -> Option<(String, Value)> {
        let doc = read_auth_doc(&xdg_config_dir(cli_name).join("auth.json"));
        let name = profile
            .or_else(|| doc.get("active_profile").and_then(Value::as_str))
            .unwrap_or("default")
            .to_string();
        let entry = doc.get("profiles")?.get(&name)?.clone();
        Some((name, entry))
    }

    /// Applies `Set-Cookie` headers to a `Cookie` header value.
    #[allow(dead_code)]
    pub fn merge_set_cookies(cookie_header: &str, headers: &[(String, String)]) -> String {
        let mut jar: Vec<(String, String)> = cookie_header
            .split(';')
            .filter_map(|p| p.trim().split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        for (_, raw) in headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie")) {
            let mut attrs = raw.split(';');
            let Some((name, value)) = attrs.next().and_then(|p| p.trim().split_once('=')) else {
                continue;
            };
            let expired = attrs.any(|a| {
                let a = a.trim().to_ascii_lowercase();
                a.strip_prefix("max-age=")
                    .and_then(|v| v.parse::<i64>().ok())
                    .is_some_and(|n| n <= 0)
                    || a.starts_with("expires=thu, 01 jan 1970")
                    || a.starts_with("expires=thu, 01-jan-1970")
            });
            jar.retain(|(k, _)| k != name);
            if !expired && !value.is_empty() {
                jar.push((name.to_string(), value.to_string()));
            }
        }
        jar.iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Persists cookies the server rotated during a stored password-login session.
    pub fn auth_store_update_cookies(cli_name: &str, headers: &[(String, String)]) {
        if super::PRIMARY_AUTH_SCHEME != "password_login"
            || super::check_primary_auth_env_state().1
            || !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        {
            return;
        }
        let Some((profile, mut entry)) = auth_store_entry(cli_name, None) else {
            return;
        };
        if entry.get("session").and_then(Value::as_str) != Some("cookie")
            || entry.get("base_url").and_then(Value::as_str) != Some(super::effective_base_url().as_str())
        {
            return;
        }
        let current = entry.get("token").and_then(Value::as_str).unwrap_or_default().to_string();
        let merged = merge_set_cookies(&current, headers);
        if merged == current {
            return;
        }
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("token".to_string(), Value::String(merged));
        }
        if let Err(e) = auth_store_save_entry(cli_name, &profile, entry) {
            eprintln!("warning: session cookies were rotated but not saved: {}", e.message);
        }
    }

    pub fn auth_store_remove(cli_name: &str, profile: &str) -> Result<(), CliError> {
        let dir = xdg_config_dir(cli_name);
        let _lock = AuthLock::acquire(&dir)?;
        let auth_path = dir.join("auth.json");
        if !auth_path.exists() {
            return Ok(());
        }
        let mut doc = read_auth_doc(&auth_path);
        if let Some(obj) = doc.as_object_mut() {
            let mut next_active = "default".to_string();
            if let Some(pmap) = obj.get_mut("profiles").and_then(Value::as_object_mut) {
                pmap.remove(profile);
                if let Some(first) = pmap.keys().next() {
                    next_active = first.clone();
                }
            }
            let current_active = obj
                .get("active_profile")
                .and_then(Value::as_str)
                .unwrap_or("default");
            if current_active == profile {
                obj.insert("active_profile".to_string(), Value::String(next_active));
            }
        }
        let encoded = serde_json::to_vec_pretty(&doc).map_err(|e| {
            CliError::new(ErrorKind::Internal, format!("failed to encode auth store: {e}"))
        })?;
        write_atomic_secure(&auth_path, &encoded)
    }

    pub fn auth_store_list(cli_name: &str) -> (String, Vec<String>) {
        let auth_path = xdg_config_dir(cli_name).join("auth.json");
        let doc = read_auth_doc(&auth_path);
        let active = doc
            .get("active_profile")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_string();
        let mut profiles: Vec<String> = doc
            .get("profiles")
            .and_then(Value::as_object)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        profiles.sort();
        (active, profiles)
    }

    pub fn auth_store_get_token(cli_name: &str, profile: Option<&str>) -> Option<String> {
        let auth_path = xdg_config_dir(cli_name).join("auth.json");
        let doc = read_auth_doc(&auth_path);
        let active = profile.unwrap_or_else(|| {
            doc.get("active_profile")
                .and_then(Value::as_str)
                .unwrap_or("default")
        });
        doc.get("profiles")
            .and_then(Value::as_object)
            .and_then(|m| m.get(active))
            .and_then(|p| p.get("token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    fn rate_limit_path(cli_name: &str) -> PathBuf {
        xdg_cache_dir(cli_name).join("rate-limit.json")
    }

    pub fn check_rate_limit_cooldown(cli_name: &str) -> Result<(), CliError> {
        let path = rate_limit_path(cli_name);
        let Ok(raw) = fs::read_to_string(&path) else {
            return Ok(());
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            return Ok(());
        };
        let Some(until) = val.get("cooldown_until").and_then(Value::as_u64) else {
            return Ok(());
        };
        let now = now_epoch_secs();
        if until > now {
            let remaining = until - now;
            return Err(CliError::new(
                ErrorKind::RateLimit,
                format!("Rate-limit cooldown active for '{cli_name}'; retry after {remaining}s"),
            )
            .with_hint("Wait for retry_after_secs before retrying")
            .with_details(json!({
                "retry_after_secs": remaining,
                "cooldown_until": until,
            })));
        }
        Ok(())
    }

    pub fn record_rate_limit_cooldown(cli_name: &str, retry_after_secs: u64) {
        let now = now_epoch_secs();
        let until = now.saturating_add(retry_after_secs);
        let payload = json!({
            "cooldown_until": until,
            "retry_after_secs": retry_after_secs,
        });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            let path = rate_limit_path(cli_name);
            let _ = write_atomic_secure(&path, &bytes);
        }
    }

    pub fn run_mcp_server(
        cli_name: &str,
        cli_version: &str,
        embedded_spec: &str,
        families_csv: Option<&str>,
        read_only: bool,
        max_bytes: usize,
    ) -> Result<(), CliError> {
        let spec: Value = serde_json::from_str(embedded_spec).map_err(|e| {
            CliError::new(ErrorKind::Internal, format!("invalid embedded schema: {e}"))
        })?;
        let allowed_families: Option<Vec<String>> = families_csv.map(|csv| {
            csv.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        });

        let stdin = std::io::stdin();
        let mut stdout = std::io::stdout().lock();
        let mut reader = BufReader::new(stdin.lock());
        let mut line = String::new();

        loop {
            line.clear();
            let n = reader.read_line(&mut line).map_err(|e| {
                CliError::new(ErrorKind::Internal, format!("mcp stdin read failed: {e}"))
            })?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let req: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {"code": -32700, "message": format!("Parse error: {e}")},
                    });
                    write_jsonrpc_line(&mut stdout, &resp)?;
                    continue;
                }
            };

            let id = req.get("id").cloned();
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            if id.is_none() {
                // JSON-RPC notification (e.g. notifications/initialized): no response.
                continue;
            }
            let id_val = id.unwrap_or(Value::Null);

            let resp = match method {
                "initialize" => json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": cli_name,
                            "version": cli_version,
                        }
                    }
                }),
                "tools/list" => {
                    let tools = build_mcp_tools(&spec, allowed_families.as_deref());
                    json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": { "tools": tools }
                    })
                }
                "tools/call" => {
                    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                    handle_mcp_tools_call(
                        &id_val,
                        &params,
                        &spec,
                        allowed_families.as_deref(),
                        read_only,
                        max_bytes,
                    )
                }
                other => json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {"code": -32601, "message": format!("Method not found: {other}")},
                }),
            };
            write_jsonrpc_line(&mut stdout, &resp)?;
        }
        Ok(())
    }

    fn write_jsonrpc_line<W: Write>(out: &mut W, val: &Value) -> Result<(), CliError> {
        let encoded = serde_json::to_string(val).map_err(|e| {
            CliError::new(ErrorKind::Internal, format!("jsonrpc encode failed: {e}"))
        })?;
        writeln!(out, "{encoded}").map_err(|e| {
            CliError::new(ErrorKind::Internal, format!("mcp stdout write failed: {e}"))
        })?;
        out.flush().map_err(|e| {
            CliError::new(ErrorKind::Internal, format!("mcp stdout flush failed: {e}"))
        })
    }

    fn mcp_tool_name(cmd_name: &str) -> String {
        cmd_name.replace(' ', "_")
    }

    fn command_allowed_by_families(cmd_name: &str, families: Option<&[String]>) -> bool {
        if cmd_name == "mcp-serve" {
            return false;
        }
        let Some(fams) = families else {
            return true;
        };
        if fams.is_empty() {
            return true;
        }
        let first = cmd_name.split_whitespace().next().unwrap_or("");
        fams.iter().any(|f| f == first || f == cmd_name)
    }

    fn build_mcp_tools(spec: &Value, families: Option<&[String]>) -> Vec<Value> {
        let Some(cmds) = spec.get("commands").and_then(Value::as_array) else {
            return Vec::new();
        };
        let mut tools = Vec::new();
        for cmd in cmds {
            let Some(name) = cmd.get("name").and_then(Value::as_str) else {
                continue;
            };
            if !command_allowed_by_families(name, families) {
                continue;
            }
            let desc = cmd
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or(name);
            let mut props = Map::new();
            let mut req_fields = Vec::new();
            if let Some(args) = cmd.get("args").and_then(Value::as_array) {
                for arg in args {
                    let Some(raw_name) = arg.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let key = raw_name.trim_start_matches('-').to_string();
                    if key.is_empty() {
                        continue;
                    }
                    let arg_type = arg
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("string");
                    let json_type = match arg_type {
                        "integer" => "integer",
                        "number" => "number",
                        "boolean" => "boolean",
                        "string[]" | "array" => "array",
                        _ => "string",
                    };
                    let mut prop = Map::new();
                    prop.insert("type".to_string(), Value::String(json_type.to_string()));
                    if let Some(d) = arg.get("description").and_then(Value::as_str) {
                        prop.insert("description".to_string(), Value::String(d.to_string()));
                    }
                    props.insert(key.clone(), Value::Object(prop));
                    if arg.get("required").and_then(Value::as_bool).unwrap_or(false) {
                        req_fields.push(Value::String(key));
                    }
                }
            }
            let mut schema = Map::new();
            schema.insert("type".to_string(), Value::String("object".to_string()));
            schema.insert("properties".to_string(), Value::Object(props));
            if !req_fields.is_empty() {
                schema.insert("required".to_string(), Value::Array(req_fields));
            }
            tools.push(json!({
                "name": mcp_tool_name(name),
                "description": desc,
                "inputSchema": Value::Object(schema),
            }));
        }
        tools
    }

    fn handle_mcp_tools_call(
        id_val: &Value,
        params: &Value,
        spec: &Value,
        families: Option<&[String]>,
        read_only: bool,
        max_bytes: usize,
    ) -> Value {
        let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
            return json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {"code": -32602, "message": "Missing params.name"},
            });
        };
        let Some(cmds) = spec.get("commands").and_then(Value::as_array) else {
            return json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {"code": -32603, "message": "Embedded schema missing commands"},
            });
        };
        let matched = cmds.iter().find(|c| {
            c.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| {
                    command_allowed_by_families(n, families)
                        && (n == tool_name || mcp_tool_name(n) == tool_name)
                })
        });
        let Some(cmd) = matched else {
            return json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {"code": -32602, "message": format!("Unknown or disallowed tool '{tool_name}'")},
            });
        };
        let cmd_name = cmd.get("name").and_then(Value::as_str).unwrap_or("");
        let mut argv: Vec<String> = cmd_name.split_whitespace().map(str::to_string).collect();
        argv.push("-o".to_string());
        argv.push("json".to_string());
        argv.push("--no-input".to_string());
        if read_only {
            argv.push("--read-only".to_string());
        }
        if max_bytes != 65536 {
            argv.push("--max-bytes".to_string());
            argv.push(max_bytes.to_string());
        }

        let arguments = params.get("arguments").and_then(Value::as_object);
        if let (Some(args_meta), Some(arg_map)) = (cmd.get("args").and_then(Value::as_array), arguments) {
            for meta in args_meta {
                let Some(raw_name) = meta.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let key = raw_name.trim_start_matches('-');
                let Some(val) = arg_map.get(key).or_else(|| arg_map.get(raw_name)) else {
                    continue;
                };
                if raw_name.starts_with('-') {
                    let arg_type = meta.get("type").and_then(Value::as_str).unwrap_or("string");
                    if arg_type == "boolean" {
                        if val.as_bool().unwrap_or(false) {
                            argv.push(raw_name.to_string());
                        }
                    } else if !val.is_null() {
                        argv.push(raw_name.to_string());
                        argv.push(scalar_text(val));
                    }
                } else if let Some(arr) = val.as_array() {
                    for item in arr {
                        argv.push(scalar_text(item));
                    }
                } else if !val.is_null() {
                    argv.push(scalar_text(val));
                }
            }
        }

        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {"code": -32603, "message": format!("failed resolving current_exe: {e}")},
                });
            }
        };

        match Command::new(exe).args(&argv).output() {
            Ok(out) => {
                let is_error = !out.status.success();
                let text = if is_error {
                    let err_txt = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    if err_txt.is_empty() {
                        String::from_utf8_lossy(&out.stdout).trim().to_string()
                    } else {
                        err_txt
                    }
                } else {
                    String::from_utf8_lossy(&out.stdout).trim().to_string()
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "isError": is_error,
                    }
                })
            }
            Err(e) => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {"code": -32603, "message": format!("failed executing tool '{tool_name}': {e}")},
            }),
        }
    }

    pub fn render_completions(cli_name: &str, cmds: &[&str], shell: &str) -> Result<String, CliError> {
        let joined = cmds.join(" ");
        let fn_name = cli_name.replace('-', "_");
        match shell.to_ascii_lowercase().as_str() {
            "bash" => Ok(format!(
                "_{fn_name}_completions() {{\n  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n  COMPREPLY=( $(compgen -W \"{joined}\" -- \"$cur\") )\n}}\ncomplete -F _{fn_name}_completions {cli_name}\n"
            )),
            "zsh" => Ok(format!(
                "#compdef {cli_name}\n_{fn_name}() {{\n  local -a commands\n  commands=({joined})\n  _describe 'command' commands\n}}\ncompdef _{fn_name} {cli_name}\n"
            )),
            "fish" => {
                let mut out = String::new();
                for c in cmds {
                    out.push_str(&format!("complete -c {cli_name} -f -a '{c}'\n"));
                }
                Ok(out)
            }
            "powershell" => {
                let quoted = cmds
                    .iter()
                    .map(|c| format!("'{c}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                Ok(format!(
                    "Register-ArgumentCompleter -Native -CommandName '{cli_name}' -ScriptBlock {{\n  param($wordToComplete)\n  @({quoted}) | Where-Object {{ $_ -like \"$wordToComplete*\" }}\n}}\n"
                ))
            }
            "elvish" => Ok(format!(
                "set edit:completion:arg-completer[{cli_name}] = {{|@args|\n  put {joined}\n}}\n"
            )),
            other => Err(CliError::new(
                ErrorKind::Usage,
                format!("unsupported shell '{other}'; expected bash, zsh, fish, powershell, or elvish"),
            )),
        }
    }
}
"####;

#[allow(clippy::too_many_arguments)]
fn emit_trie_level<'a>(
    enum_name: &str,
    nodes: &BTreeMap<&'a str, CmdNode<'a>>,
    counter: &mut usize,
    extra_enums: &mut String,
    arg_structs: &mut String,
    handler_fns: &mut String,
    variants_out: &mut String,
    match_arms_out: &mut String,
    read_only_hint_lit: &str,
    reserved_variants: &[&str],
    bindings_buf: &mut Vec<FieldBinding<'a>>,
    ident_buf: &mut String,
    variant_buf: &mut String,
    used_variants_stack: &mut Vec<std::ops::Range<usize>>,
) {
    let saved_variant_len = variant_buf.len();
    let saved_used_len = used_variants_stack.len();

    for (&seg, node) in nodes {
        let variant_range = unique_pascal_ident_push(
            seg,
            reserved_variants,
            variant_buf,
            &used_variants_stack[saved_used_len..],
        );
        used_variants_stack.push(variant_range.clone());

        if node.children.is_empty() {
            if let Some(ep) = node.leaf {
                *counter += 1;
                let id = *counter;
                fill_endpoint_bindings(ep, bindings_buf, ident_buf);
                emit_endpoint_struct_and_handler(
                    ep,
                    id,
                    bindings_buf,
                    ident_buf,
                    read_only_hint_lit,
                    arg_structs,
                    handler_fns,
                );
                let variant = &variant_buf[variant_range];
                variants_out.push_str("    #[command(name = ");
                push_rust_str_lit(variants_out, seg);
                variants_out.push_str(", about = ");
                push_rust_str_lit(variants_out, &ep.description);
                variants_out.push_str(")]\n    ");
                variants_out.push_str(variant);
                variants_out.push_str("(Box<EndpointArgs");
                push_usize(variants_out, id);
                variants_out.push_str(">),\n");

                match_arms_out.push_str("        ");
                match_arms_out.push_str(enum_name);
                match_arms_out.push_str("::");
                match_arms_out.push_str(variant);
                match_arms_out.push_str("(args) => handle_endpoint_");
                push_usize(match_arms_out, id);
                match_arms_out.push_str("(*args, global),\n");
            }
        } else {
            *counter += 1;
            let child_id = *counter;
            let mut child_enum_buf = [0u8; 28];
            let child_enum = format_subcmd_stack(&mut child_enum_buf, child_id);
            let mut child_variants = String::with_capacity(node.children.len() * 128);
            let mut child_arms = String::with_capacity(node.children.len() * 96);

            emit_trie_level(
                child_enum,
                &node.children,
                counter,
                extra_enums,
                arg_structs,
                handler_fns,
                &mut child_variants,
                &mut child_arms,
                read_only_hint_lit,
                &[],
                bindings_buf,
                ident_buf,
                variant_buf,
                used_variants_stack,
            );

            extra_enums.push_str(
                "#[derive(Debug, Subcommand)]\n#[allow(clippy::enum_variant_names)]\nenum ",
            );
            extra_enums.push_str(child_enum);
            extra_enums.push_str(" {\n");
            extra_enums.push_str(&child_variants);
            extra_enums.push_str("}\n\nfn dispatch_sub_");
            push_usize(extra_enums, child_id);
            extra_enums.push_str("(cmd: ");
            extra_enums.push_str(child_enum);
            extra_enums.push_str(", global: &GlobalOpts) -> Result<runtime::CommandOutput, runtime::CliError> {\n    match cmd {\n");
            extra_enums.push_str(&child_arms);
            extra_enums.push_str("    }\n}\n\n");

            let variant = &variant_buf[variant_range];
            if let Some(ep) = node.leaf {
                *counter += 1;
                let id = *counter;
                fill_endpoint_bindings(ep, bindings_buf, ident_buf);
                emit_endpoint_struct_and_handler(
                    ep,
                    id,
                    bindings_buf,
                    ident_buf,
                    read_only_hint_lit,
                    arg_structs,
                    handler_fns,
                );
                variants_out.push_str("    #[command(name = ");
                push_rust_str_lit(variants_out, seg);
                variants_out.push_str(", about = ");
                push_rust_str_lit(variants_out, &ep.description);
                variants_out.push_str(")]\n    ");
                variants_out.push_str(variant);
                variants_out
                    .push_str(" {\n        #[command(flatten)]\n        args: Box<EndpointArgs");
                push_usize(variants_out, id);
                variants_out
                    .push_str(">,\n        #[command(subcommand)]\n        command: Option<");
                variants_out.push_str(child_enum);
                variants_out.push_str(">,\n    },\n");

                match_arms_out.push_str("        ");
                match_arms_out.push_str(enum_name);
                match_arms_out.push_str("::");
                match_arms_out.push_str(variant);
                match_arms_out.push_str(
                    " { args, command } => match command {\n            Some(sub) => dispatch_sub_",
                );
                push_usize(match_arms_out, child_id);
                match_arms_out.push_str("(sub, global),\n            None => handle_endpoint_");
                push_usize(match_arms_out, id);
                match_arms_out.push_str("(*args, global),\n        },\n");
            } else {
                variants_out.push_str("    #[command(name = ");
                push_rust_str_lit(variants_out, seg);
                variants_out.push_str(", about = \"Commands for ");
                push_rust_str_body(variants_out, seg);
                variants_out.push_str("\")]\n    ");
                variants_out.push_str(variant);
                variants_out.push_str(" {\n        #[command(subcommand)]\n        command: ");
                variants_out.push_str(child_enum);
                variants_out.push_str(",\n    },\n");

                match_arms_out.push_str("        ");
                match_arms_out.push_str(enum_name);
                match_arms_out.push_str("::");
                match_arms_out.push_str(variant);
                match_arms_out.push_str(" { command } => dispatch_sub_");
                push_usize(match_arms_out, child_id);
                match_arms_out.push_str("(command, global),\n");
            }
        }
    }

    used_variants_stack.truncate(saved_used_len);
    variant_buf.truncate(saved_variant_len);
}

fn format_subcmd_stack(buf: &mut [u8; 28], mut id: usize) -> &str {
    buf[..6].copy_from_slice(b"SubCmd");
    let mut digits = [0u8; 20];
    let mut pos = digits.len();
    if id == 0 {
        pos -= 1;
        digits[pos] = b'0';
    } else {
        while id > 0 {
            pos -= 1;
            digits[pos] = b'0' + (id % 10) as u8;
            id /= 10;
        }
    }
    let dlen = digits.len() - pos;
    buf[6..6 + dlen].copy_from_slice(&digits[pos..]);
    std::str::from_utf8(&buf[..6 + dlen]).unwrap_or("SubCmd")
}

fn is_command_reserved_flag(ep: &EndpointSpec, flag_no_dashes: &str) -> bool {
    if RESERVED_GLOBAL_FLAGS.contains(&flag_no_dashes) {
        return true;
    }
    if flag_no_dashes == "dry-run" && ep.effects != Effects::ReadOnly {
        return true;
    }
    if flag_no_dashes == "yes" && ep.destructive {
        return true;
    }
    if flag_no_dashes == "fields"
        && ep.output_kind == OutputKind::Data
        && (ep.cardinality == Some(Cardinality::Unbounded) || ep.output_fields.len() > 10)
    {
        return true;
    }
    if flag_no_dashes == "idempotency-key" && ep.effects == Effects::NonIdempotent {
        return true;
    }
    false
}

fn is_flag_available(bindings: &[FieldBinding<'_>], candidate: &str) -> bool {
    !RESERVED_GLOBAL_FLAGS.contains(&candidate)
        && !bindings
            .iter()
            .any(|b| b.clap_long.as_deref() == Some(candidate))
}

#[cfg(test)]
fn build_endpoint_plan<'a>(ep: &'a EndpointSpec, id: usize) -> EndpointPlan<'a> {
    let mut bindings = Vec::with_capacity(ep.params.len() + 4);
    let mut ident_buf = String::with_capacity(128);
    fill_endpoint_bindings(ep, &mut bindings, &mut ident_buf);
    EndpointPlan {
        ep,
        id,
        bindings,
        ident_buf,
    }
}

fn fill_endpoint_bindings<'a>(
    ep: &'a EndpointSpec,
    bindings: &mut Vec<FieldBinding<'a>>,
    ident_buf: &mut String,
) {
    bindings.clear();
    ident_buf.clear();

    for p in ep.params.iter().filter(|p| p.param_type != "const") {
        if is_secret_param(p) {
            let trimmed = p.cli_flag.trim_start_matches('-');
            let candidate: Cow<'a, str> = if trimmed.is_empty() {
                Cow::Owned(p.name.replace('_', "-"))
            } else {
                Cow::Borrowed(trimmed)
            };
            let base_long: Cow<'a, str> = if is_command_reserved_flag(ep, candidate.as_ref()) {
                Cow::Owned(format!("param-{candidate}"))
            } else {
                candidate
            };
            let target = (p.name.as_str(), p.param_type == "secret_md5");
            if let Some(BindingKind::Secret { targets, required }) = bindings
                .iter_mut()
                .find(|b: &&mut FieldBinding<'a>| {
                    matches!(b.kind, BindingKind::Secret { .. })
                        && b.clap_long.as_deref() == Some(base_long.as_ref())
                })
                .map(|b| &mut b.kind)
            {
                targets.push(target);
                *required |= p.required;
                continue;
            }
            let long_name: Cow<'a, str> = if is_flag_available(bindings, base_long.as_ref()) {
                base_long
            } else {
                let mut suffix = 2usize;
                loop {
                    let disambig = format!("{base_long}-{suffix}");
                    if is_flag_available(bindings, &disambig) {
                        break Cow::Owned(disambig);
                    }
                    suffix += 1;
                }
            };
            let field_ident = unique_arg_field(long_name.as_ref(), bindings, ident_buf);
            bindings.push(FieldBinding {
                field_ident,
                clap_long: Some(long_name),
                rust_type: RustArgType::BoolFlag,
                help: Cow::Borrowed(p.description.as_deref().unwrap_or("")),
                param_type: p.param_type.as_str(),
                default: None,
                kind: BindingKind::Secret {
                    targets: vec![target],
                    required: p.required,
                },
            });
            continue;
        }
        let help: Cow<'a, str> = match p.description.as_deref() {
            Some(d) => Cow::Borrowed(d),
            None => Cow::Owned(format!("Parameter '{}'", p.name)),
        };
        let (clap_long, field_ident) = if p.cli_flag.starts_with('-') {
            let trimmed = p.cli_flag.trim_start_matches('-');
            let candidate: Cow<'a, str> = if trimmed.is_empty() {
                Cow::Owned(p.name.replace('_', "-"))
            } else {
                Cow::Borrowed(trimmed)
            };
            let base_long: Cow<'a, str> = if is_command_reserved_flag(ep, candidate.as_ref()) {
                Cow::Owned(format!("param-{candidate}"))
            } else {
                candidate
            };
            let long_name: Cow<'a, str> = if is_flag_available(bindings, base_long.as_ref()) {
                base_long
            } else {
                let mut suffix = 2usize;
                loop {
                    let disambig = format!("{base_long}-{suffix}");
                    if is_flag_available(bindings, &disambig) {
                        break Cow::Owned(disambig);
                    }
                    suffix += 1;
                }
            };
            let ident = unique_arg_field(long_name.as_ref(), bindings, ident_buf);
            (Some(long_name), ident)
        } else {
            let base = if p.cli_flag.is_empty() {
                p.name.as_str()
            } else {
                p.cli_flag.as_str()
            };
            let ident = unique_arg_field(base, bindings, ident_buf);
            (None, ident)
        };

        let rust_type = match (p.param_type.as_str(), p.required) {
            ("integer", true) => RustArgType::I64Req,
            ("integer", false) => RustArgType::I64Opt,
            ("number", true) => RustArgType::F64Req,
            ("number", false) => RustArgType::F64Opt,
            ("boolean", true) => RustArgType::BoolReq,
            ("boolean", false) => RustArgType::BoolOpt,
            (_, true) => RustArgType::StringReq,
            (_, false) => RustArgType::StringOpt,
        };

        bindings.push(FieldBinding {
            param_type: p.param_type.as_str(),
            default: p.default.as_ref(),
            field_ident,
            clap_long,
            rust_type,
            help,
            kind: BindingKind::Param {
                wire_name: Cow::Borrowed(p.name.as_str()),
                location: p.location,
            },
        });
    }

    // Wire pagination & --fields for unbounded data commands, and --fields for wide
    // Single/Bounded data commands (matching compile_target_to_clispec).
    if ep.output_kind == OutputKind::Data && ep.cardinality == Some(Cardinality::Unbounded) {
        if is_flag_available(bindings, "limit") {
            let field_ident = unique_arg_field("limit", bindings, ident_buf);
            bindings.push(FieldBinding {
                param_type: "",
                default: None,
                field_ident,
                clap_long: Some(Cow::Borrowed("limit")),
                rust_type: RustArgType::I64Opt,
                help: Cow::Borrowed("Maximum items per page"),
                kind: BindingKind::Param {
                    wire_name: Cow::Borrowed("limit"),
                    location: ParamLocation::Query,
                },
            });
        }
        if let Some(pag) = &ep.pagination {
            match pag.style {
                PaginationStyle::Cursor => {
                    if let Some(carg) = &pag.cursor_arg {
                        let long = carg.trim_start_matches('-');
                        if !long.is_empty() && is_flag_available(bindings, long) {
                            let wire_name: Cow<'a, str> = if long.contains('-') {
                                Cow::Owned(long.replace('-', "_"))
                            } else {
                                Cow::Borrowed(long)
                            };
                            let field_ident = unique_arg_field(long, bindings, ident_buf);
                            bindings.push(FieldBinding {
                                param_type: "",
                                default: None,
                                field_ident,
                                clap_long: Some(Cow::Borrowed(long)),
                                rust_type: RustArgType::StringOpt,
                                help: Cow::Borrowed("Cursor for next page"),
                                kind: BindingKind::Param {
                                    wire_name,
                                    location: ParamLocation::Query,
                                },
                            });
                        }
                    }
                }
                PaginationStyle::Offset => {
                    if let Some(oarg) = &pag.offset_arg {
                        let long = oarg.trim_start_matches('-');
                        if !long.is_empty() && is_flag_available(bindings, long) {
                            let wire_name: Cow<'a, str> = if long.contains('-') {
                                Cow::Owned(long.replace('-', "_"))
                            } else {
                                Cow::Borrowed(long)
                            };
                            let field_ident = unique_arg_field(long, bindings, ident_buf);
                            bindings.push(FieldBinding {
                                param_type: "",
                                default: None,
                                field_ident,
                                clap_long: Some(Cow::Borrowed(long)),
                                rust_type: RustArgType::I64Opt,
                                help: Cow::Borrowed("Offset into collection"),
                                kind: BindingKind::Param {
                                    wire_name,
                                    location: ParamLocation::Query,
                                },
                            });
                        }
                    }
                }
                PaginationStyle::None => {}
            }
        }
        if is_flag_available(bindings, "fields") {
            let field_ident = unique_arg_field("fields", bindings, ident_buf);
            bindings.push(FieldBinding {
                param_type: "",
                default: None,
                field_ident,
                clap_long: Some(Cow::Borrowed("fields")),
                rust_type: RustArgType::StringOpt,
                help: Cow::Borrowed("Comma-separated output fields to project"),
                kind: BindingKind::Fields,
            });
        }
    } else if ep.output_kind == OutputKind::Data
        && ep.output_fields.len() > 10
        && is_flag_available(bindings, "fields")
    {
        let field_ident = unique_arg_field("fields", bindings, ident_buf);
        bindings.push(FieldBinding {
            param_type: "",
            default: None,
            field_ident,
            clap_long: Some(Cow::Borrowed("fields")),
            rust_type: RustArgType::StringOpt,
            help: Cow::Borrowed("Comma-separated output fields to project"),
            kind: BindingKind::Fields,
        });
    }

    if ep.effects != Effects::ReadOnly && is_flag_available(bindings, "dry-run") {
        let field_ident = unique_arg_field("dry-run", bindings, ident_buf);
        bindings.push(FieldBinding {
            param_type: "",
            default: None,
            field_ident,
            clap_long: Some(Cow::Borrowed("dry-run")),
            rust_type: RustArgType::BoolFlag,
            help: Cow::Borrowed("Preview redacted wire request without executing"),
            kind: BindingKind::DryRun,
        });
    }

    if ep.destructive && is_flag_available(bindings, "yes") {
        let field_ident = unique_arg_field("yes", bindings, ident_buf);
        bindings.push(FieldBinding {
            param_type: "",
            default: None,
            field_ident,
            clap_long: Some(Cow::Borrowed("yes")),
            rust_type: RustArgType::BoolFlag,
            help: Cow::Borrowed("Confirm destructive operation without a TTY"),
            kind: BindingKind::Yes,
        });
    }

    if ep
        .media_type
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("multipart/form-data"))
        && !bindings.iter().any(|b| {
            matches!(
                b.kind,
                BindingKind::Param {
                    location: ParamLocation::Body,
                    ..
                }
            )
        })
        && is_flag_available(bindings, "file")
    {
        let field_ident = unique_arg_field("file", bindings, ident_buf);
        bindings.push(FieldBinding {
            param_type: "",
            default: None,
            field_ident,
            clap_long: Some(Cow::Borrowed("file")),
            rust_type: RustArgType::StringOpt,
            help: Cow::Borrowed(
                "Multipart file or form field (prefix with @path to upload file bytes)",
            ),
            kind: BindingKind::Param {
                wire_name: Cow::Borrowed("file"),
                location: ParamLocation::Body,
            },
        });
    }

    if ep.effects == Effects::NonIdempotent && is_flag_available(bindings, "idempotency-key") {
        let field_ident = unique_arg_field("idempotency-key", bindings, ident_buf);
        bindings.push(FieldBinding {
            param_type: "",
            default: None,
            field_ident,
            clap_long: Some(Cow::Borrowed("idempotency-key")),
            rust_type: RustArgType::StringOpt,
            help: Cow::Borrowed("Caller-supplied key making retries safe"),
            kind: BindingKind::IdempotencyKey,
        });
    }
}

fn emit_endpoint_struct_and_handler(
    ep: &EndpointSpec,
    id: usize,
    bindings: &[FieldBinding<'_>],
    ident_buf: &str,
    read_only_hint_lit: &str,
    arg_structs: &mut String,
    handler_fns: &mut String,
) {
    // 1. Emit clap::Args struct
    arg_structs.push_str("#[derive(Debug, clap::Args)]\nstruct EndpointArgs");
    push_usize(arg_structs, id);
    arg_structs.push_str(" {\n");
    for b in bindings {
        let ty_str = match b.rust_type {
            RustArgType::StringReq => "String",
            RustArgType::StringOpt => "Option<String>",
            RustArgType::I64Req => "i64",
            RustArgType::I64Opt => "Option<i64>",
            RustArgType::F64Req => "f64",
            RustArgType::F64Opt => "Option<f64>",
            RustArgType::BoolReq | RustArgType::BoolFlag => "bool",
            RustArgType::BoolOpt => "Option<bool>",
        };
        arg_structs.push_str("    #[arg(");
        if let Some(default) = b.default {
            arg_structs.push_str("default_value = ");
            match default {
                serde_json::Value::String(s) => push_rust_str_lit(arg_structs, s),
                serde_json::Value::Bool(v) => {
                    arg_structs.push_str(if *v { "\"true\"" } else { "\"false\"" });
                }
                serde_json::Value::Number(n) => {
                    if let Some(u) = n.as_u64() {
                        arg_structs.push('"');
                        push_u64(arg_structs, u);
                        arg_structs.push('"');
                    } else if let Some(i) = n.as_i64() {
                        arg_structs.push('"');
                        push_i64(arg_structs, i);
                        arg_structs.push('"');
                    } else {
                        let text = default.to_string();
                        push_rust_str_lit(arg_structs, &text);
                    }
                }
                _ => {
                    let text = default.to_string();
                    push_rust_str_lit(arg_structs, &text);
                }
            }
            arg_structs.push_str(", ");
        }
        match (b.clap_long.as_deref(), b.rust_type) {
            (Some(long), RustArgType::BoolReq) => {
                arg_structs.push_str("long = ");
                push_rust_str_lit(arg_structs, long);
                arg_structs.push_str(", action = clap::ArgAction::Set, help = ");
                push_rust_str_lit(arg_structs, b.help.as_ref());
            }
            (
                Some(long),
                RustArgType::I64Req
                | RustArgType::I64Opt
                | RustArgType::F64Req
                | RustArgType::F64Opt,
            ) => {
                arg_structs.push_str("long = ");
                push_rust_str_lit(arg_structs, long);
                arg_structs.push_str(", allow_hyphen_values = true, help = ");
                push_rust_str_lit(arg_structs, b.help.as_ref());
            }
            (Some(long), _) => {
                arg_structs.push_str("long = ");
                push_rust_str_lit(arg_structs, long);
                arg_structs.push_str(", help = ");
                push_rust_str_lit(arg_structs, b.help.as_ref());
            }
            (None, _) => {
                arg_structs.push_str("help = ");
                push_rust_str_lit(arg_structs, b.help.as_ref());
            }
        }
        arg_structs.push_str(")]\n    ");
        arg_structs.push_str(&ident_buf[b.field_ident.clone()]);
        arg_structs.push_str(": ");
        arg_structs.push_str(ty_str);
        arg_structs.push_str(",\n");
    }
    arg_structs.push_str("}\n\n");

    // 2. Emit endpoint handler function directly into handler_fns
    let has_path_params = bindings.iter().any(|b| {
        matches!(
            b.kind,
            BindingKind::Param {
                location: ParamLocation::Path,
                ..
            }
        )
    });
    let has_const_body = ep.params.iter().any(|p| {
        p.param_type == "const" && p.location == ParamLocation::Body && p.default.is_some()
    });
    let has_body_params = has_const_body
        || bindings.iter().any(|b| {
            matches!(
                b.kind,
                BindingKind::Secret { .. }
                    | BindingKind::Param {
                        location: ParamLocation::Body,
                        ..
                    }
            )
        });

    let body = handler_fns;
    body.push_str("fn handle_endpoint_");
    push_usize(body, id);
    body.push_str("(args: EndpointArgs");
    push_usize(body, id);
    body.push_str(", global: &GlobalOpts) -> Result<runtime::CommandOutput, runtime::CliError> {\n    let _ = (&args, global);\n");

    // Hard rail: --read-only blocks any mutating command before execution.
    if ep.effects != Effects::ReadOnly {
        body.push_str("    if global.read_only {\n        return Err(runtime::CliError::new(\n            runtime::ErrorKind::PolicyDenied,\n            format!(\"Command '{}' is mutating and blocked by --read-only\", ");
        push_rust_str_lit(body, &ep.command_path);
        body.push_str("),\n        )\n        .with_hint(");
        body.push_str(read_only_hint_lit);
        body.push_str("));\n    }\n");
    }

    if has_path_params {
        body.push_str("    let mut path = ");
    } else {
        body.push_str("    let path = ");
    }
    push_rust_str_lit(body, &ep.path_template);
    body.push_str(".to_string();\n    let mut query_pairs: Vec<(String, String)> = Vec::new();\n    let mut headers: Vec<(String, String)> = Vec::new();\n    let mut cookies: Vec<String> = Vec::new();\n");
    if has_body_params {
        body.push_str(
            "    let mut body_map: serde_json::Map<String, Value> = serde_json::Map::new();\n",
        );
        if has_const_body {
            for p in ep
                .params
                .iter()
                .filter(|p| p.param_type == "const" && p.location == ParamLocation::Body)
            {
                if let Some(d) = &p.default {
                    let json_text = d.to_string();
                    body.push_str("    runtime::body_set(&mut body_map, ");
                    push_rust_str_lit(body, &p.name);
                    body.push_str(", serde_json::from_str(");
                    push_rust_str_lit(body, &json_text);
                    body.push_str(").unwrap_or(Value::Null));\n");
                }
            }
        }
    }

    for (hk, hv) in &ep.static_headers {
        body.push_str("    headers.push((");
        push_rust_str_lit(body, hk);
        body.push_str(".to_string(), ");
        push_rust_str_lit(body, hv);
        body.push_str(".to_string()));\n");
    }

    body.push_str("    apply_auth_to_request(&mut headers, &mut query_pairs, &mut cookies);\n    runtime::apply_user_session_cookies(&mut cookies, &effective_base_url(), COOKIE_ENV, COOKIE_JAR_ENV)?;\n");

    let dry_run_field: Option<&str> = bindings
        .iter()
        .find(|b| matches!(b.kind, BindingKind::DryRun))
        .map(|b| &ident_buf[b.field_ident.clone()]);
    let mut yes_field: Option<&str> = None;
    let mut fields_field: Option<&str> = None;
    let mut idem_field: Option<&str> = None;

    for b in bindings {
        match &b.kind {
            BindingKind::DryRun => {}
            BindingKind::Secret { targets, required } => {
                let f = &ident_buf[b.field_ident.clone()];
                let flag = b.clap_long.as_deref().unwrap_or_default();
                let label = flag.trim_end_matches("-stdin");
                body.push_str("    if ");
                if *required {
                    body.push_str("true");
                } else {
                    body.push_str("args.");
                    body.push_str(f);
                }
                body.push_str(" {\n        let secret = if ");
                if let Some(d) = dry_run_field {
                    body.push_str("args.");
                    body.push_str(d);
                } else {
                    body.push_str("false");
                }
                body.push_str(" {\n            None\n        } else {\n            Some(secrets::read_secret(");
                push_rust_str_lit(body, label);
                body.push_str(", args.");
                body.push_str(f);
                body.push_str(", global.no_input)?)\n        };\n");
                for (name, md5) in targets {
                    let value = if *md5 {
                        "secrets::md5_hex(s)"
                    } else {
                        "s.clone()"
                    };
                    body.push_str("        runtime::body_set(&mut body_map, ");
                    push_rust_str_lit(body, name);
                    body.push_str(", Value::String(secret.as_ref().map_or_else(|| \"<REDACTED>\".to_string(), |s| ");
                    body.push_str(value);
                    body.push_str(")));\n");
                }
                body.push_str("    }\n");
            }
            BindingKind::Yes => yes_field = Some(&ident_buf[b.field_ident.clone()]),
            BindingKind::Fields => fields_field = Some(&ident_buf[b.field_ident.clone()]),
            BindingKind::IdempotencyKey => idem_field = Some(&ident_buf[b.field_ident.clone()]),
            BindingKind::Param {
                wire_name,
                location,
            } => {
                let wire = wire_name.as_ref();
                let f = &ident_buf[b.field_ident.clone()];
                let is_opt = matches!(
                    b.rust_type,
                    RustArgType::StringOpt
                        | RustArgType::I64Opt
                        | RustArgType::F64Opt
                        | RustArgType::BoolOpt
                );

                match location {
                    ParamLocation::Path => {
                        if is_opt {
                            body.push_str("    if let Some(ref v) = args.");
                            body.push_str(f);
                            body.push_str(
                                " {\n        path = runtime::apply_path_or_url(&path, \"",
                            );
                            push_rust_str_body(body, wire);
                            body.push_str("\", &v.to_string());\n    }\n");
                        } else {
                            body.push_str("    path = runtime::apply_path_or_url(&path, \"");
                            push_rust_str_body(body, wire);
                            body.push_str("\", &args.");
                            body.push_str(f);
                            body.push_str(".to_string());\n");
                        }
                    }
                    ParamLocation::Query
                        if matches!(b.param_type, "string[]" | "array" | "query_string") =>
                    {
                        if is_opt {
                            body.push_str("    if let Some(v) = &args.");
                            body.push_str(f);
                            body.push_str(" {\n        ");
                        } else {
                            body.push_str("    if let Some(v) = Some(&args.");
                            body.push_str(f);
                            body.push_str(") {\n        ");
                        }
                        if matches!(b.param_type, "string[]" | "array") {
                            body.push_str("for item in v.split(',').filter(|s| !s.is_empty()) {\n            query_pairs.push((");
                            push_rust_str_lit(body, wire);
                            body.push_str(".to_string(), item.to_string()));\n        }\n    }\n");
                        } else {
                            body.push_str(
                                "query_pairs.extend(runtime::parse_query_string(v));\n    }\n",
                            );
                        }
                    }
                    ParamLocation::Query => {
                        if is_opt {
                            body.push_str("    if let Some(ref v) = args.");
                            body.push_str(f);
                            body.push_str(" {\n        query_pairs.push((");
                            push_rust_str_lit(body, wire);
                            body.push_str(".to_string(), v.to_string()));\n    }\n");
                        } else {
                            body.push_str("    query_pairs.push((");
                            push_rust_str_lit(body, wire);
                            body.push_str(".to_string(), args.");
                            body.push_str(f);
                            body.push_str(".to_string()));\n");
                        }
                    }
                    ParamLocation::Header => {
                        if is_opt {
                            body.push_str("    if let Some(ref v) = args.");
                            body.push_str(f);
                            body.push_str(" {\n        headers.push((");
                            push_rust_str_lit(body, wire);
                            body.push_str(".to_string(), v.to_string()));\n    }\n");
                        } else {
                            body.push_str("    headers.push((");
                            push_rust_str_lit(body, wire);
                            body.push_str(".to_string(), args.");
                            body.push_str(f);
                            body.push_str(".to_string()));\n");
                        }
                    }
                    ParamLocation::Cookie => {
                        if is_opt {
                            body.push_str("    if let Some(ref v) = args.");
                            body.push_str(f);
                            body.push_str(" {\n        cookies.push(format!(\"{}={}\", ");
                            push_rust_str_lit(body, wire);
                            body.push_str(", v));\n    }\n");
                        } else {
                            body.push_str("    cookies.push(format!(\"{}={}\", ");
                            push_rust_str_lit(body, wire);
                            body.push_str(", args.");
                            body.push_str(f);
                            body.push_str("));\n");
                        }
                    }
                    ParamLocation::Body => {
                        let flag_name = b.clap_long.as_deref().unwrap_or(f);
                        if is_opt {
                            body.push_str("    if let Some(ref v) = args.");
                            body.push_str(f);
                            body.push_str(" {\n        ");
                        } else {
                            body.push_str("    {\n        let v = &args.");
                            body.push_str(f);
                            body.push_str(";\n        ");
                        }
                        match b.param_type {
                            "json_body" => {
                                body.push_str("body_map.extend(runtime::parse_json_object(\"--");
                                push_rust_str_body(body, flag_name);
                                body.push_str("\", v)?);");
                            }
                            "json" => {
                                body.push_str("runtime::body_set(&mut body_map, ");
                                push_rust_str_lit(body, wire);
                                body.push_str(", runtime::json_or_string(v));");
                            }
                            "object" => {
                                body.push_str("runtime::body_set(&mut body_map, ");
                                push_rust_str_lit(body, wire);
                                body.push_str(", Value::Object(runtime::parse_json_object(\"--");
                                push_rust_str_body(body, flag_name);
                                body.push_str("\", v)?));");
                            }
                            "array" => {
                                body.push_str("runtime::body_set(&mut body_map, ");
                                push_rust_str_lit(body, wire);
                                body.push_str(", runtime::parse_json_array(\"--");
                                push_rust_str_body(body, flag_name);
                                body.push_str("\", v)?);");
                            }
                            "file" => {
                                body.push_str("runtime::body_set(&mut body_map, ");
                                push_rust_str_lit(body, wire);
                                body.push_str(", Value::String(format!(\"@{}\", v.trim_start_matches('@'))));");
                            }
                            _ => {
                                body.push_str("runtime::body_set(&mut body_map, ");
                                push_rust_str_lit(body, wire);
                                body.push_str(", json!(v));");
                            }
                        }
                        body.push_str("\n    }\n");
                    }
                }
            }
        }
    }

    // Wire --idempotency-key header (auto-generating deterministic key when idempotency_header is configured)
    let idem_header_name = ep
        .idempotency_header
        .as_deref()
        .unwrap_or("Idempotency-Key");
    if let Some(f) = idem_field {
        body.push_str("    let has_idem_key = args.");
        body.push_str(f);
        body.push_str(".is_some();\n    if let Some(ref key) = args.");
        body.push_str(f);
        body.push_str(" {\n        headers.push((");
        push_rust_str_lit(body, idem_header_name);
        body.push_str(".to_string(), key.clone()));\n    }");
        if ep.idempotency_header.is_some() {
            body.push_str(" else {\n        headers.push((");
            push_rust_str_lit(body, idem_header_name);
            body.push_str(".to_string(), runtime::deterministic_id(\"idem\")));\n    }");
        }
        body.push('\n');
    } else {
        body.push_str("    let has_idem_key = false;\n");
    }

    // Attach deterministic X-Request-Id header when not already provided
    body.push_str(
        "    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(\"x-request-id\")) {\n        headers.push((\"X-Request-Id\".to_string(), runtime::deterministic_id(\"req\")));\n    }\n    if !cookies.is_empty() {\n        headers.push((\"Cookie\".to_string(), cookies.join(\"; \")));\n    }\n",
    );
    let is_multipart = ep
        .media_type
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("multipart/form-data"));
    let is_form_urlencoded = ep
        .media_type
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("application/x-www-form-urlencoded"));
    let is_sse = ep.output_kind == OutputKind::Stream
        || ep
            .media_type
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("text/event-stream"));
    if is_sse {
        body.push_str(
            "    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(\"accept\")) {\n        headers.push((\"Accept\".to_string(), \"text/event-stream\".to_string()));\n    }\n",
        );
    }
    let sends_empty_object = matches!(ep.method.as_str(), "POST" | "PUT" | "PATCH")
        && ep
            .media_type
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("application/json"));
    if has_body_params {
        if is_multipart {
            body.push_str(
                "    let (body_val, raw_body_val) = if body_map.is_empty() {\n        (None, None)\n    } else {\n        let boundary = \"----cli-anything-boundary\";\n        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(\"content-type\")) {\n            headers.push((\"Content-Type\".to_string(), format!(\"multipart/form-data; boundary={boundary}\")));\n        }\n        let form_fields: Vec<(String, String)> = body_map\n            .iter()\n            .flat_map(|(k, v)| runtime::form_values(k, v))\n            .collect();\n        let raw_bytes = runtime::build_multipart_body(&form_fields, boundary)?;\n        (Some(Value::Object(body_map)), Some(raw_bytes))\n    };\n",
            );
        } else if is_form_urlencoded {
            body.push_str(
                "    let (body_val, raw_body_val) = if body_map.is_empty() {\n        (None, None)\n    } else {\n        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(\"content-type\")) {\n            headers.push((\"Content-Type\".to_string(), \"application/x-www-form-urlencoded\".to_string()));\n        }\n        let form_fields: Vec<(String, String)> = body_map\n            .iter()\n            .map(|(k, v)| {\n                let s = match v {\n                    Value::String(st) => st.clone(),\n                    other => other.to_string(),\n                };\n                (k.clone(), s)\n            })\n            .collect();\n        let raw_bytes = runtime::build_form_urlencoded_body(&form_fields);\n        (Some(Value::Object(body_map)), Some(raw_bytes))\n    };\n",
            );
        } else {
            let empty = if sends_empty_object {
                "false"
            } else {
                "body_map.is_empty()"
            };
            body.push_str("    let raw_body_val: Option<Vec<u8>> = None;\n    let body_val = if ");
            body.push_str(empty);
            body.push_str(" {\n        None\n    } else {\n        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(\"content-type\")) {\n            headers.push((\"Content-Type\".to_string(), \"application/json\".to_string()));\n        }\n        Some(Value::Object(body_map))\n    };\n");
        }
    } else if sends_empty_object {
        body.push_str("    headers.push((\"Content-Type\".to_string(), \"application/json\".to_string()));\n    let body_val: Option<Value> = Some(json!({}));\n    let raw_body_val: Option<Vec<u8>> = None;\n");
    } else {
        body.push_str("    let body_val: Option<Value> = None;\n    let raw_body_val: Option<Vec<u8>> = None;\n");
    }

    body.push_str(
        "    let path_and_query = if query_pairs.is_empty() {\n        path\n    } else {\n        let q = query_pairs\n            .iter()\n            .map(|(k, v)| format!(\"{}={}\", runtime::percent_encode(k), runtime::percent_encode(v)))\n            .collect::<Vec<_>>()\n            .join(\"&\");\n        format!(\"{path}?{q}\")\n    };\n    let req = runtime::WireRequestSpec {\n        command: ",
    );
    push_rust_str_lit(body, &ep.command_path);
    body.push_str(",\n        method: ");
    push_rust_str_lit(body, &ep.method);
    body.push_str(",\n        base_url: effective_base_url(),\n        path_and_query,\n        headers,\n        body: body_val,\n        raw_body: raw_body_val,\n    };\n");

    // --dry-run preview (redacted wire preview, zero network)
    if let Some(f) = dry_run_field {
        body.push_str("    if args.");
        body.push_str(f);
        body.push_str(" {\n        return Ok(runtime::CommandOutput::Data(runtime::build_dry_run_preview(&req)));\n    }\n");
    }

    // Destructive non-TTY refusal (--yes)
    if ep.destructive {
        body.push_str("    runtime::confirm_destructive(");
        push_rust_str_lit(body, &ep.command_path);
        body.push_str(", ");
        if let Some(f) = yes_field {
            body.push_str("args.");
            body.push_str(f);
        } else {
            body.push_str("false");
        }
        body.push_str(", global.no_input)?;\n");
    }

    let non_idemp_flag = if ep.effects == Effects::NonIdempotent {
        "!has_idem_key"
    } else {
        "false"
    };
    body.push_str("    let _ = has_idem_key;\n    let resp = runtime::execute_http11(&req, ");
    body.push_str(non_idemp_flag);
    body.push_str(")?;\n    runtime::auth_store_update_cookies(CLI_NAME, &resp.headers);\n    if let Some(err) = runtime::map_http_status_error(&resp) {\n        return Err(err);\n    }\n");

    match ep.output_kind {
        OutputKind::Opaque => {
            body.push_str("    Ok(runtime::CommandOutput::Opaque(resp.body))\n");
        }
        OutputKind::Stream => {
            body.push_str(
                "    Ok(runtime::CommandOutput::Stream(String::from_utf8_lossy(&resp.body).into_owned()))\n",
            );
        }
        OutputKind::Data if is_sse => {
            body.push_str(
                "    Ok(runtime::CommandOutput::Stream(String::from_utf8_lossy(&resp.body).into_owned()))\n",
            );
        }
        OutputKind::Data => {
            body.push_str(
                "    let parsed: Value = runtime::parse_response_data(resp.status, &resp.body);\n",
            );
            if let Some(f) = fields_field {
                body.push_str("    let output = match args.");
                body.push_str(f);
                body.push_str(".as_deref() {\n        Some(csv) => runtime::project_fields(parsed, csv),\n        None => parsed,\n    };\n    Ok(runtime::CommandOutput::Data(output))\n");
            } else {
                body.push_str("    Ok(runtime::CommandOutput::Data(parsed))\n");
            }
        }
    }

    body.push_str("}\n\n");
}

fn sanitize_env_var(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        String::new()
    } else if trimmed.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        format!("CLI_{trimmed}")
    } else {
        trimmed
    }
}

fn primary_auth_env_var(auth: &AuthFlow, env_prefix: &str) -> String {
    let raw = match auth {
        AuthFlow::None => String::new(),
        AuthFlow::BearerToken { env_var, .. }
        | AuthFlow::BasicAuth { env_var }
        | AuthFlow::ApiKey { env_var, .. } => env_var.clone(),
        AuthFlow::OAuth2Pkce { .. } | AuthFlow::OAuth2DeviceCode { .. } => {
            format!("{env_prefix}_TOKEN")
        }
        AuthFlow::BrowserSession { .. } | AuthFlow::PasswordLogin { .. } => {
            format!("{env_prefix}_COOKIE")
        }
        AuthFlow::MutualTls { cert_env_var, .. } => cert_env_var.clone(),
        AuthFlow::HmacSigning { .. } => format!("{env_prefix}_API_SECRET"),
    };
    sanitize_env_var(&raw)
}

fn render_single_auth_env_check_expr(auth: &AuthFlow, env_prefix: &str) -> String {
    match auth {
        AuthFlow::None => "true".to_string(),
        AuthFlow::BearerToken { env_var, .. }
        | AuthFlow::BasicAuth { env_var }
        | AuthFlow::ApiKey { env_var, .. } => format!(
            "std::env::var({}).ok().is_some_and(|v| !v.trim().is_empty())",
            rust_str_lit(&sanitize_env_var(env_var))
        ),
        AuthFlow::OAuth2Pkce { .. } | AuthFlow::OAuth2DeviceCode { .. } => format!(
            "std::env::var({}).ok().is_some_and(|v| !v.trim().is_empty())",
            rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_TOKEN")))
        ),
        AuthFlow::BrowserSession { .. } | AuthFlow::PasswordLogin { .. } => format!(
            "std::env::var({}).ok().is_some_and(|v| !v.trim().is_empty())",
            rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_COOKIE")))
        ),
        AuthFlow::MutualTls {
            cert_env_var,
            key_env_var,
        } => format!(
            "(std::env::var({}).ok().is_some_and(|v| !v.trim().is_empty()) && std::env::var({}).ok().is_some_and(|v| !v.trim().is_empty()))",
            rust_str_lit(&sanitize_env_var(cert_env_var)),
            rust_str_lit(&sanitize_env_var(key_env_var))
        ),
        AuthFlow::HmacSigning { algorithm, .. } => {
            let secret_lit = rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_API_SECRET")));
            let is_sigv4 = algorithm.to_ascii_uppercase().contains("AWS4")
                || algorithm.to_ascii_lowercase().contains("sigv4");
            if is_sigv4 {
                format!(
                    "(std::env::var({secret_lit}).ok().is_some_and(|v| !v.trim().is_empty()) || std::env::var(\"AWS_SECRET_ACCESS_KEY\").ok().is_some_and(|v| !v.trim().is_empty()))"
                )
            } else {
                format!("std::env::var({secret_lit}).ok().is_some_and(|v| !v.trim().is_empty())")
            }
        }
    }
}

fn render_auth_check_fn(
    primary: &AuthFlow,
    alternatives: &[&AuthFlow],
    env_prefix: &str,
) -> String {
    let primary_scheme = auth_scheme_name(primary);
    let primary_check_expr = render_single_auth_env_check_expr(primary, env_prefix);

    let primary_fn = format!(
        "#[allow(dead_code)]\nfn check_primary_auth_env_state() -> (&'static str, bool) {{\n    let ok = {primary_check_expr};\n    ({}, ok)\n}}\n",
        rust_str_lit(primary_scheme)
    );

    let mut env_body = String::new();
    if matches!(primary, AuthFlow::None) && alternatives.is_empty() {
        env_body.push_str("    (\"none\", true)\n");
    } else {
        env_body.push_str(
            "    let (primary_kind, primary_ok) = check_primary_auth_env_state();\n    if primary_ok {\n        return (primary_kind, true);\n    }\n",
        );
        for alt in alternatives {
            let alt_scheme = rust_str_lit(auth_scheme_name(alt));
            let alt_expr = render_single_auth_env_check_expr(alt, env_prefix);
            env_body.push_str(&format!(
                "    if {alt_expr} {{\n        return ({alt_scheme}, true);\n    }}\n"
            ));
        }
        env_body.push_str("    (primary_kind, false)\n");
    }
    let env_fn = format!(
        "#[allow(dead_code)]\nfn check_auth_env_state() -> (&'static str, bool) {{\n{env_body}}}\n"
    );

    let mut alt_entries = String::new();
    for alt in alternatives {
        let alt_scheme = rust_str_lit(auth_scheme_name(alt));
        let alt_env = rust_str_lit(&primary_auth_env_var(alt, env_prefix));
        let alt_expr = render_single_auth_env_check_expr(alt, env_prefix);
        alt_entries.push_str(&format!(
            "        json!({{\n            \"scheme\": {alt_scheme},\n            \"env_var\": {alt_env},\n            \"configured\": {alt_expr},\n        }}),\n"
        ));
    }
    let alts_fn = format!(
        "#[allow(dead_code)]\nfn auth_alternatives_status() -> Vec<Value> {{\n    vec![\n{alt_entries}    ]\n}}\n"
    );

    let combined = if matches!(primary, AuthFlow::None) && alternatives.is_empty() {
        "fn check_auth_state() -> (&'static str, bool) {\n    (\"none\", true)\n}\n"
    } else {
        "fn check_auth_state() -> (&'static str, bool) {\n    let (kind, env_ok) = check_auth_env_state();\n    let stored_ok = runtime::auth_store_get_token(CLI_NAME, None).is_some();\n    (kind, env_ok || stored_ok)\n}\n"
    };
    format!("{primary_fn}{env_fn}{alts_fn}{combined}")
}

fn render_single_auth_env_apply(auth: &AuthFlow, env_prefix: &str) -> String {
    match auth {
        AuthFlow::None => String::new(),
        AuthFlow::MutualTls {
            cert_env_var,
            key_env_var,
        } => {
            let cert_lit = rust_str_lit(&sanitize_env_var(cert_env_var));
            let key_lit = rust_str_lit(&sanitize_env_var(key_env_var));
            format!(
                "    if let (Some(cert_path), Some(key_path)) = (\n        std::env::var({cert_lit}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),\n        std::env::var({key_lit}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),\n    ) {{\n        headers.push((\"X-Mutual-Tls-Cert\".to_string(), cert_path));\n        headers.push((\"X-Mutual-Tls-Key\".to_string(), key_path));\n        return;\n    }}\n"
            )
        }
        AuthFlow::HmacSigning {
            algorithm,
            signed_headers,
        } => {
            let secret_env_lit =
                rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_API_SECRET")));
            let access_key_env_lit =
                rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_ACCESS_KEY_ID")));
            let session_env_lit =
                rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_SESSION_TOKEN")));
            let alg_lit = rust_str_lit(algorithm);
            let signed_hdrs = if signed_headers.is_empty() {
                "host;x-amz-date".to_string()
            } else {
                signed_headers.join(";")
            };
            let signed_hdrs_lit = rust_str_lit(&signed_hdrs);
            let is_sigv4 = algorithm.to_ascii_uppercase().contains("AWS4")
                || algorithm.to_ascii_lowercase().contains("sigv4");
            if is_sigv4 {
                format!(
                    "    if let Some(secret) = std::env::var({secret_env_lit}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).or_else(|| std::env::var(\"AWS_SECRET_ACCESS_KEY\").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())) {{\n        let access_key = std::env::var({access_key_env_lit}).ok().or_else(|| std::env::var(\"AWS_ACCESS_KEY_ID\").ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| \"UNSET_ACCESS_KEY\".to_string());\n        let amz_date = runtime::sigv4_amz_date();\n        let date_stamp = amz_date.get(..8).unwrap_or(\"19700101\");\n        headers.push((\"X-Amz-Date\".to_string(), amz_date.clone()));\n        if let Some(sess) = std::env::var({session_env_lit}).ok().or_else(|| std::env::var(\"AWS_SESSION_TOKEN\").ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {{\n            headers.push((\"X-Amz-Security-Token\".to_string(), sess));\n        }}\n        let sig = runtime::hmac_signature_hex(&secret, &format!(\"{alg}:{{amz_date}}:{{access_key}}\"));\n        headers.push((\"Authorization\".to_string(), format!(\"{alg} Credential={{access_key}}/{{date_stamp}}/us-east-1/execute-api/aws4_request, SignedHeaders={sh}, Signature={{sig}}\")));\n        return;\n    }}\n",
                    alg = algorithm,
                    sh = signed_hdrs
                )
            } else {
                format!(
                    "    if let Some(secret) = std::env::var({secret_env_lit}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {{\n        let ts = runtime::sigv4_amz_date();\n        let sig = runtime::hmac_signature_hex(&secret, &format!(\"{{}}:{{ts}}:{{}}\", {alg_lit}, {signed_hdrs_lit}));\n        headers.push((\"X-Signature-Algorithm\".to_string(), {alg_lit}.to_string()));\n        headers.push((\"X-Signature\".to_string(), sig));\n        return;\n    }}\n"
                )
            }
        }
        AuthFlow::BearerToken { env_var, .. } => format!(
            "    if let Some(tok) = std::env::var({}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {{\n        headers.push((\"Authorization\".to_string(), format!(\"Bearer {{tok}}\")));\n        return;\n    }}\n",
            rust_str_lit(&sanitize_env_var(env_var))
        ),
        AuthFlow::BasicAuth { env_var } => format!(
            "    if let Some(creds) = std::env::var({}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {{\n        let encoded = runtime::base64_encode(creds.as_bytes());\n        headers.push((\"Authorization\".to_string(), format!(\"Basic {{encoded}}\")));\n        return;\n    }}\n",
            rust_str_lit(&sanitize_env_var(env_var))
        ),
        AuthFlow::OAuth2Pkce { .. } | AuthFlow::OAuth2DeviceCode { .. } => format!(
            "    if let Some(tok) = std::env::var({}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {{\n        headers.push((\"Authorization\".to_string(), format!(\"Bearer {{tok}}\")));\n        return;\n    }}\n",
            rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_TOKEN")))
        ),
        AuthFlow::ApiKey {
            placement,
            name,
            env_var,
        } => {
            let env_lit = rust_str_lit(&sanitize_env_var(env_var));
            let name_lit = rust_str_lit(name);
            match placement {
                ParamLocation::Header => format!(
                    "    if let Some(key) = std::env::var({env_lit}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {{\n        headers.push(({name_lit}.to_string(), key));\n        return;\n    }}\n"
                ),
                ParamLocation::Query => format!(
                    "    if let Some(key) = std::env::var({env_lit}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {{\n        query.push(({name_lit}.to_string(), key));\n        return;\n    }}\n"
                ),
                ParamLocation::Cookie => format!(
                    "    if let Some(key) = std::env::var({env_lit}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {{\n        cookies.push(format!(\"{{}}={{}}\", {name_lit}, key));\n        return;\n    }}\n"
                ),
                ParamLocation::Path | ParamLocation::Body => String::new(),
            }
        }
        AuthFlow::PasswordLogin { .. } => {
            let cookie_env = rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_COOKIE")));
            format!(
                "    if let Some(cookie) = std::env::var({cookie_env}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {{\n        cookies.push(cookie);\n        return;\n    }}\n"
            )
        }
        AuthFlow::BrowserSession { csrf_header, .. } => {
            let cookie_env = rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_COOKIE")));
            let csrf_block = if let Some(csrf) = csrf_header {
                let csrf_env = rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_CSRF_TOKEN")));
                let csrf_lit = rust_str_lit(csrf);
                format!(
                    "        if let Ok(tok) = std::env::var({csrf_env}) && !tok.trim().is_empty() {{\n            headers.push(({csrf_lit}.to_string(), tok.trim().to_string()));\n        }}\n"
                )
            } else {
                String::new()
            };
            format!(
                "    if let Some(cookie) = std::env::var({cookie_env}).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {{\n        cookies.push(cookie);\n{csrf_block}        return;\n    }}\n"
            )
        }
    }
}

fn render_stored_token_apply(primary: &AuthFlow, env_prefix: &str) -> String {
    match primary {
        AuthFlow::None | AuthFlow::MutualTls { .. } => String::new(),
        AuthFlow::BearerToken { .. }
        | AuthFlow::OAuth2Pkce { .. }
        | AuthFlow::OAuth2DeviceCode { .. } => {
            "    if let Some(tok) = runtime::auth_store_get_token(CLI_NAME, None) {\n        headers.push((\"Authorization\".to_string(), format!(\"Bearer {tok}\")));\n    }\n".to_string()
        }
        AuthFlow::BasicAuth { .. } => {
            "    if let Some(creds) = runtime::auth_store_get_token(CLI_NAME, None) {\n        let encoded = runtime::base64_encode(creds.as_bytes());\n        headers.push((\"Authorization\".to_string(), format!(\"Basic {encoded}\")));\n    }\n".to_string()
        }
        AuthFlow::ApiKey {
            placement, name, ..
        } => {
            let name_lit = rust_str_lit(name);
            match placement {
                ParamLocation::Header => format!(
                    "    if let Some(key) = runtime::auth_store_get_token(CLI_NAME, None) {{\n        headers.push(({name_lit}.to_string(), key));\n    }}\n"
                ),
                ParamLocation::Query => format!(
                    "    if let Some(key) = runtime::auth_store_get_token(CLI_NAME, None) {{\n        query.push(({name_lit}.to_string(), key));\n    }}\n"
                ),
                ParamLocation::Cookie => format!(
                    "    if let Some(key) = runtime::auth_store_get_token(CLI_NAME, None) {{\n        cookies.push(format!(\"{{}}={{}}\", {name_lit}, key));\n    }}\n"
                ),
                ParamLocation::Path | ParamLocation::Body => String::new(),
            }
        }
        // Session credentials go only to the origin that issued them.
        AuthFlow::PasswordLogin { .. } => {
            "    if let Some((_, entry)) = runtime::auth_store_entry(CLI_NAME, None)\n        && entry.get(\"base_url\").and_then(Value::as_str) == Some(effective_base_url().as_str())\n        && let Some(tok) = entry.get(\"token\").and_then(Value::as_str).filter(|t| !t.is_empty())\n    {\n        if entry.get(\"session\").and_then(Value::as_str) == Some(\"bearer\") {\n            headers.push((\"Authorization\".to_string(), format!(\"Bearer {tok}\")));\n        } else {\n            cookies.push(tok.to_string());\n        }\n    }\n".to_string()
        }
        AuthFlow::BrowserSession { csrf_header, .. } => {
            let csrf_block = if let Some(csrf) = csrf_header {
                let csrf_env = rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_CSRF_TOKEN")));
                let csrf_lit = rust_str_lit(csrf);
                format!(
                    "        if let Ok(tok) = std::env::var({csrf_env}) && !tok.trim().is_empty() {{\n            headers.push(({csrf_lit}.to_string(), tok.trim().to_string()));\n        }}\n"
                )
            } else {
                String::new()
            };
            format!(
                "    if let Some(cookie) = runtime::auth_store_get_token(CLI_NAME, None) {{\n        cookies.push(cookie);\n{csrf_block}    }}\n"
            )
        }
        AuthFlow::HmacSigning {
            algorithm,
            signed_headers,
        } => {
            let access_key_env_lit =
                rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_ACCESS_KEY_ID")));
            let session_env_lit =
                rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_SESSION_TOKEN")));
            let alg_lit = rust_str_lit(algorithm);
            let signed_hdrs = if signed_headers.is_empty() {
                "host;x-amz-date".to_string()
            } else {
                signed_headers.join(";")
            };
            let signed_hdrs_lit = rust_str_lit(&signed_hdrs);
            let is_sigv4 = algorithm.to_ascii_uppercase().contains("AWS4")
                || algorithm.to_ascii_lowercase().contains("sigv4");
            if is_sigv4 {
                format!(
                    "    if let Some(secret) = runtime::auth_store_get_token(CLI_NAME, None) {{\n        let access_key = std::env::var({access_key_env_lit}).ok().or_else(|| std::env::var(\"AWS_ACCESS_KEY_ID\").ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| \"UNSET_ACCESS_KEY\".to_string());\n        let amz_date = runtime::sigv4_amz_date();\n        let date_stamp = amz_date.get(..8).unwrap_or(\"19700101\");\n        headers.push((\"X-Amz-Date\".to_string(), amz_date.clone()));\n        if let Some(sess) = std::env::var({session_env_lit}).ok().or_else(|| std::env::var(\"AWS_SESSION_TOKEN\").ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {{\n            headers.push((\"X-Amz-Security-Token\".to_string(), sess));\n        }}\n        let sig = runtime::hmac_signature_hex(&secret, &format!(\"{alg}:{{amz_date}}:{{access_key}}\"));\n        headers.push((\"Authorization\".to_string(), format!(\"{alg} Credential={{access_key}}/{{date_stamp}}/us-east-1/execute-api/aws4_request, SignedHeaders={sh}, Signature={{sig}}\")));\n    }}\n",
                    alg = algorithm,
                    sh = signed_hdrs
                )
            } else {
                format!(
                    "    if let Some(secret) = runtime::auth_store_get_token(CLI_NAME, None) {{\n        let ts = runtime::sigv4_amz_date();\n        let sig = runtime::hmac_signature_hex(&secret, &format!(\"{{}}:{{ts}}:{{}}\", {alg_lit}, {signed_hdrs_lit}));\n        headers.push((\"X-Signature-Algorithm\".to_string(), {alg_lit}.to_string()));\n        headers.push((\"X-Signature\".to_string(), sig));\n    }}\n"
                )
            }
        }
    }
}

fn render_auth_apply_fn(
    primary: &AuthFlow,
    alternatives: &[&AuthFlow],
    env_prefix: &str,
) -> String {
    let sig = "#[allow(dead_code)]\nfn apply_auth_to_request(headers: &mut Vec<(String, String)>, query: &mut Vec<(String, String)>, cookies: &mut Vec<String>) {\n    let _ = (&headers, &query, &cookies);\n";
    let mut body = String::new();
    body.push_str(&render_single_auth_env_apply(primary, env_prefix));
    for alt in alternatives {
        body.push_str(&render_single_auth_env_apply(alt, env_prefix));
    }
    body.push_str(&render_stored_token_apply(primary, env_prefix));
    format!("{sig}{body}}}\n")
}

const SECRETS_MODULE: &str = r##"
mod secrets {
    use super::runtime::{CliError, ErrorKind};
    use std::io::{BufRead, IsTerminal};

    /// Reads one line of stdin when `from_stdin`, otherwise prompts without echo.
    pub fn read_secret(label: &str, from_stdin: bool, no_input: bool) -> Result<String, CliError> {
        let io_err = |e: std::io::Error| {
            CliError::new(ErrorKind::Internal, format!("failed reading {label}: {e}"))
        };
        let raw = if from_stdin {
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line).map_err(io_err)?;
            line
        } else if !no_input && std::io::stdin().is_terminal() {
            // Exiting on a pasted leading newline would hand the rest of the secret to the shell.
            let mut line = String::new();
            for attempt in 0..3 {
                if attempt > 0 {
                    eprintln!("nothing received; many terminals paste with Ctrl+Shift+V");
                }
                line = rpassword::prompt_password(format!("{label}: ")).map_err(io_err)?;
                if !line.is_empty() {
                    break;
                }
            }
            line
        } else {
            return Err(CliError::new(
                ErrorKind::TtyRequired,
                format!("{label} required, but no TTY is available to prompt on"),
            )
            .with_hint(format!("Pipe it on stdin and pass --{label}-stdin")));
        };
        let secret = raw.trim_end_matches(['\r', '\n']).to_string();
        if secret.is_empty() {
            return Err(CliError::new(ErrorKind::Usage, format!("empty {label}")));
        }
        Ok(secret)
    }

    /// Some APIs accept only the MD5 of a password; this is their wire format, not storage.
    #[allow(dead_code)]
    pub fn md5_hex(input: &str) -> String {
        format!("{:x}", md5::compute(input.as_bytes()))
    }
}
"##;

/// Renders `auth login` for [`AuthFlow::PasswordLogin`].
fn render_password_login_fn(flow: &AuthFlow, env_prefix: &str) -> String {
    let AuthFlow::PasswordLogin {
        login_path,
        username_field,
        password_field,
        password_md5,
        static_fields,
        bearer,
        form_urlencoded,
    } = flow
    else {
        return String::new();
    };
    let user_env = rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_USERNAME")));
    let pass_env = rust_str_lit(&sanitize_env_var(&format!("{env_prefix}_PASSWORD")));
    let path_lit = rust_str_lit(login_path);
    let user_field = rust_str_lit(username_field);
    let pass_field = rust_str_lit(password_field);
    let wire_password = if *password_md5 {
        "secrets::md5_hex(&password)"
    } else {
        "password"
    };
    let bearer_arm = if *bearer {
        "Some(tok)"
    } else {
        "Some(tok) if cookies.is_empty()"
    };
    let (content_type, body_expr, raw_expr) = if *form_urlencoded {
        (
            "application/x-www-form-urlencoded",
            "Some(Value::Object(body.clone()))",
            "Some(runtime::build_form_urlencoded_body(&form_fields))",
        )
    } else {
        ("application/json", "Some(Value::Object(body))", "None")
    };
    let form_fields_setup = if *form_urlencoded {
        r#"    let form_fields: Vec<(String, String)> = body
        .iter()
        .map(|(k, v)| {
            let s = match v {
                Value::String(st) => st.clone(),
                other => other.to_string(),
            };
            (k.clone(), s)
        })
        .collect();
"#
    } else {
        ""
    };
    let statics: String = static_fields
        .iter()
        .map(|(name, value)| {
            format!(
                "    runtime::body_set(&mut body, {}, serde_json::from_str({}).unwrap_or(Value::Null));\n",
                rust_str_lit(name),
                rust_str_lit(&value.to_string())
            )
        })
        .collect();
    format!(
        r##"
fn handle_password_login(
    username: Option<String>,
    password_stdin: bool,
    profile: &str,
    global: &GlobalOpts,
) -> Result<runtime::CommandOutput, runtime::CliError> {{
    let env_value = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let username = match username.or_else(|| env_value({user_env})) {{
        Some(u) => u,
        None if runtime::tui_enabled(global.no_input) && std::io::stdin().is_terminal() => {{
            eprint!("username: ");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).map_err(|e| {{
                runtime::CliError::new(runtime::ErrorKind::Internal, format!("failed reading username: {{e}}"))
            }})?;
            line.trim().to_string()
        }}
        None => {{
            return Err(runtime::CliError::new(runtime::ErrorKind::Usage, "username required")
                .with_hint(auth_login_hint(PRIMARY_AUTH_SCHEME)));
        }}
    }};
    let password = match env_value({pass_env}) {{
        Some(p) if !password_stdin => p,
        _ => secrets::read_secret("password", password_stdin, global.no_input)?,
    }};
    let mut body = serde_json::Map::new();
{statics}    runtime::body_set(&mut body, {user_field}, Value::String(username));
    runtime::body_set(&mut body, {pass_field}, Value::String({wire_password}));
    let base_url = effective_base_url();
    let mut login_cookies = String::new();
    if {form_urlencoded} {{
        let login_get = runtime::WireRequestSpec {{
            command: "auth login",
            method: "GET",
            base_url: base_url.clone(),
            path_and_query: {path_lit}.to_string(),
            headers: Vec::new(),
            body: None,
            raw_body: None,
        }};
        if let Ok(pre) = runtime::execute_http11(&login_get, false) {{
            login_cookies = runtime::merge_set_cookies("", &pre.headers);
            let html = String::from_utf8_lossy(&pre.body);
            for (name, value) in runtime::extract_html_csrf_fields(&html) {{
                runtime::body_set(&mut body, &name, Value::String(value));
            }}
        }}
    }}
{form_fields_setup}    let mut login_headers = vec![("Content-Type".to_string(), "{content_type}".to_string())];
    if !login_cookies.is_empty() {{
        login_headers.push(("Cookie".to_string(), login_cookies));
    }}
    let req = runtime::WireRequestSpec {{
        command: "auth login",
        method: "POST",
        base_url: base_url.clone(),
        path_and_query: {path_lit}.to_string(),
        headers: login_headers,
        body: {body_expr},
        raw_body: {raw_expr},
    }};
    let resp = runtime::execute_http11(&req, true)?;
    if matches!(resp.status, 401 | 403) {{
        return Err(runtime::CliError::new(
            runtime::ErrorKind::Auth,
            format!("login rejected (HTTP {{}}): check username and password", resp.status),
        ));
    }}
    if let Some(err) = runtime::map_http_status_error(&resp) {{
        return Err(err);
    }}

    let reply: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    let access_token = [&reply, &reply["data"]].into_iter().find_map(|v| {{
        ["accessToken", "access_token", "token", "jwt"]
            .iter()
            .find_map(|k| v.get(*k).and_then(Value::as_str))
    }});
    let cookies = runtime::merge_set_cookies("", &resp.headers);
    let (session, credential) = match access_token {{
        {bearer_arm} => ("bearer", tok.to_string()),
        _ => ("cookie", cookies),
    }};
    if credential.is_empty() {{
        return Err(runtime::CliError::new(
            runtime::ErrorKind::Auth,
            "login succeeded but the response carried no session cookie or token",
        ));
    }}
    let claims = access_token.map(jwt_claims).unwrap_or(Value::Null);
    let mut entry = json!({{
        "token": credential,
        "auth_kind": PRIMARY_AUTH_SCHEME,
        "session": session,
        "base_url": base_url,
    }});
    if let Some(obj) = entry.as_object_mut()
        && !claims.is_null()
    {{
        obj.insert("claims".to_string(), claims.clone());
    }}
    runtime::auth_store_save_entry(CLI_NAME, profile, entry)?;
    Ok(runtime::CommandOutput::Data(json!({{
        "authenticated": true,
        "profile": profile,
        "auth_kind": PRIMARY_AUTH_SCHEME,
        "session": session,
        "claims": claims,
    }})))
}}

/// Scalar claims of a JWT (user id, username, expiry), unverified and for display only.
fn jwt_claims(token: &str) -> Value {{
    let Some(payload) = token.split('.').nth(1) else {{
        return Value::Null;
    }};
    let mut bytes = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in payload.bytes() {{
        let v = match c {{
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => continue,
        }};
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {{
            bits -= 8;
            bytes.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }}
    }}
    match serde_json::from_slice(&bytes) {{
        Ok(Value::Object(mut map)) => {{
            map.retain(|_, v| !v.is_object() && !v.is_array());
            Value::Object(map)
        }}
        _ => Value::Null,
    }}
}}
"##
    )
}

/// Renders `generated/tests/conformance.rs` verifying embedded `schema` JSON and `--help` mentions `schema`.
pub(crate) fn render_generated_conformance_test(target: &TargetSpec) -> String {
    let pkg_name = sanitize_crate_name(&target.cli_name);
    let cli_name_lit = rust_str_lit(&target.cli_name);
    let bin_env = format!("CARGO_BIN_EXE_{pkg_name}");
    let bin_env_lit = rust_str_lit(&bin_env);

    format!(
        r#"#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

#[test]
fn embedded_schema_is_valid_clispec_v03_json() {{
    let out = Command::new(env!({bin_env_lit}))
        .arg("schema")
        .output()
        .expect("failed to execute generated binary");
    assert!(
        out.status.success(),
        "schema exited non-zero: stderr={{}}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("schema output must be valid JSON");
    assert_eq!(doc["clispec"], "0.3");
    assert_eq!(doc["name"], {cli_name_lit});
    let commands = doc["commands"]
        .as_array()
        .expect("schema.commands must be an array");
    assert!(
        commands.iter().any(|c| c["name"] == "schema"),
        "schema must declare itself in commands"
    );
}}

#[test]
fn root_help_mentions_schema() {{
    let out = Command::new(env!({bin_env_lit}))
        .arg("--help")
        .output()
        .expect("failed to execute generated binary --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("schema"),
        "root --help must mention 'schema', got:\n{{stdout}}"
    );
}}

#[test]
fn doctor_and_completions_conform() {{
    let doc_out = Command::new(env!({bin_env_lit}))
        .args(["doctor", "-o", "json"])
        .output()
        .expect("failed to run doctor");
    assert!(doc_out.status.success());
    let val: serde_json::Value =
        serde_json::from_slice(&doc_out.stdout).expect("doctor must emit valid JSON");
    assert_eq!(val["ok"], true);

    let comp_out = Command::new(env!({bin_env_lit}))
        .args(["completions", "bash", "-o", "json"])
        .output()
        .expect("failed to run completions");
    assert!(comp_out.status.success());
    let text = String::from_utf8_lossy(&comp_out.stdout);
    assert!(
        !text.trim_start().starts_with('{{'),
        "opaque completions must not be wrapped in JSON"
    );
}}
"#
    )
}

fn insert_trie<'a>(
    map: &mut BTreeMap<&'a str, CmdNode<'a>>,
    tokens: &[&'a str],
    ep: &'a EndpointSpec,
) {
    let Some((&first, rest)) = tokens.split_first() else {
        return;
    };
    let entry = map.entry(first).or_default();
    if rest.is_empty() {
        if entry.leaf.is_none() {
            entry.leaf = Some(ep);
        }
    } else {
        insert_trie(&mut entry.children, rest, ep);
    }
}

fn unique_pascal_ident_push(
    seg: &str,
    reserved: &[&str],
    variant_buf: &mut String,
    used_level: &[std::ops::Range<usize>],
) -> std::ops::Range<usize> {
    let start = variant_buf.len();
    for part in seg.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            variant_buf.push(first.to_ascii_uppercase());
            for rest in chars {
                variant_buf.push(rest.to_ascii_lowercase());
            }
        }
    }
    let needs_prefix = variant_buf.len() == start
        || variant_buf.as_bytes()[start].is_ascii_digit()
        || &variant_buf[start..] == "Self";
    if needs_prefix {
        variant_buf.insert_str(start, "Cmd");
    }
    let is_taken = |buf: &str, start: usize| {
        let cand = &buf[start..];
        reserved.contains(&cand) || used_level.iter().any(|r| &buf[r.clone()] == cand)
    };
    if !is_taken(variant_buf, start) {
        return start..variant_buf.len();
    }
    let base_end = variant_buf.len();
    let mut idx = 2usize;
    loop {
        variant_buf.truncate(base_end);
        push_usize(variant_buf, idx);
        if !is_taken(variant_buf, start) {
            return start..variant_buf.len();
        }
        idx += 1;
    }
}

fn unique_arg_field(
    raw: &str,
    bindings: &[FieldBinding<'_>],
    ident_buf: &mut String,
) -> std::ops::Range<usize> {
    let start = ident_buf.len();
    ident_buf.push_str("arg_");
    let mut prev_us = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            ident_buf.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && ident_buf.len() > start + 4 {
            ident_buf.push('_');
            prev_us = true;
        }
    }
    while ident_buf.len() > start + 4 && ident_buf.ends_with('_') {
        ident_buf.pop();
    }
    if ident_buf.len() == start + 4 {
        ident_buf.push_str("val");
    }
    let is_taken = |buf: &str, start: usize| {
        let cand = &buf[start..];
        bindings.iter().any(|b| &buf[b.field_ident.clone()] == cand)
    };
    if !is_taken(ident_buf, start) {
        return start..ident_buf.len();
    }
    let base_end = ident_buf.len();
    let mut idx = 2usize;
    loop {
        ident_buf.truncate(base_end);
        ident_buf.push('_');
        push_usize(ident_buf, idx);
        if !is_taken(ident_buf, start) {
            return start..ident_buf.len();
        }
        idx += 1;
    }
}

fn push_usize(out: &mut String, mut n: usize) {
    if n == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    if let Ok(s) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

fn push_u64(out: &mut String, mut n: u64) {
    if n == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    if let Ok(s) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

fn push_i64(out: &mut String, n: i64) {
    if n < 0 {
        out.push('-');
    }
    push_u64(out, n.unsigned_abs());
}

fn push_rust_str_body(out: &mut String, s: &str) {
    let bytes = s.as_bytes();
    if !bytes.iter().any(|&b| b < 0x20 || b == b'"' || b == b'\\') {
        out.push_str(s);
        return;
    }
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            0x00..=0x1f => {
                if start < i {
                    out.push_str(&s[start..i]);
                }
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let esc_buf = [
                    b'\\',
                    b'x',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0x0f) as usize],
                ];
                if let Ok(esc_str) = std::str::from_utf8(&esc_buf) {
                    out.push_str(esc_str);
                }
                start = i + 1;
                continue;
            }
            _ => continue,
        };
        if start < i {
            out.push_str(&s[start..i]);
        }
        out.push_str(esc);
        start = i + 1;
    }
    if start < bytes.len() {
        out.push_str(&s[start..]);
    }
}

fn push_rust_str_lit(out: &mut String, s: &str) {
    out.push('"');
    push_rust_str_body(out, s);
    out.push('"');
}

fn rust_str_lit(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    push_rust_str_lit(&mut out, s);
    out
}

fn raw_rust_string_hashes(s: &str) -> usize {
    if !s.contains("\"##") {
        return 2;
    }
    let mut hashes = 3usize;
    loop {
        let mut closing = String::with_capacity(1 + hashes);
        closing.push('"');
        for _ in 0..hashes {
            closing.push('#');
        }
        if !s.contains(&closing) {
            return hashes;
        }
        hashes += 1;
    }
}

struct RawRustStrLit<'a>(&'a str);

impl std::fmt::Display for RawRustStrLit<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hashes = raw_rust_string_hashes(self.0);
        f.write_str("r")?;
        for _ in 0..hashes {
            f.write_str("#")?;
        }
        f.write_str("\"")?;
        f.write_str(self.0)?;
        f.write_str("\"")?;
        for _ in 0..hashes {
            f.write_str("#")?;
        }
        Ok(())
    }
}

fn escape_toml_string(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
        .replace('\r', "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cli_anything_ir::{PolicyMode, TargetKind, compile_target_to_clispec};
    use std::collections::BTreeSet;

    #[test]
    fn rust_str_lit_emits_valid_rust_escapes() {
        let ctrl_only: String = (0u8..=0x1f).map(|b| b as char).collect();
        let ctrl_lit = rust_str_lit(&ctrl_only);
        assert!(ctrl_lit.starts_with('"') && ctrl_lit.ends_with('"'));
        assert!(ctrl_lit.contains("\\x00"), "NUL must use \\x00: {ctrl_lit}");
        assert!(ctrl_lit.contains("\\x08"), "BS must use \\x08: {ctrl_lit}");
        assert!(ctrl_lit.contains("\\x0c"), "FF must use \\x0c: {ctrl_lit}");
        assert!(ctrl_lit.contains("\\x1f"), "US must use \\x1f: {ctrl_lit}");
        assert!(ctrl_lit.contains("\\n"));
        assert!(ctrl_lit.contains("\\r"));
        assert!(ctrl_lit.contains("\\t"));
        assert!(
            !ctrl_lit.contains("\\b"),
            "must never emit JSON \\b escape: {ctrl_lit}"
        );
        assert!(
            !ctrl_lit.contains("\\f"),
            "must never emit JSON \\f escape: {ctrl_lit}"
        );
        assert!(
            !ctrl_lit.contains("\\u00"),
            "must never emit JSON \\u00xx escape: {ctrl_lit}"
        );

        let mixed = "héllo 🚀 \"quoted\" \\backslash\\";
        let mixed_lit = rust_str_lit(mixed);
        assert!(mixed_lit.contains("\\\""));
        assert!(mixed_lit.contains("\\\\"));
        assert!(mixed_lit.contains("héllo 🚀"));
    }

    #[test]
    fn record_har_reserved_and_declared_in_enriched_clispec() {
        assert!(RESERVED_GLOBAL_FLAGS.contains(&"record-har"));
        let target = TargetSpec {
            schema_version: 1,
            cli_name: "demo-har".to_string(),
            version: "0.1.0".to_string(),
            description: "Demo HAR CLI".to_string(),
            kind: TargetKind::Spec,
            policy: PolicyMode::CleanRoom,
            base_url: "https://api.example.com".to_string(),
            extra_origins: Vec::new(),
            auth: AuthFlow::None,
            auth_alternatives: Vec::new(),
            endpoints: vec![EndpointSpec {
                command_path: "items get".to_string(),
                description: "Get item".to_string(),
                method: "GET".to_string(),
                path_template: "/items".to_string(),
                effects: Effects::ReadOnly,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive: false,
                idempotency_header: None,
                static_headers: Vec::new(),
                params: vec![ParamSpec {
                    name: "record_har".to_string(),
                    cli_flag: "--record-har".to_string(),
                    location: ParamLocation::Query,
                    required: false,
                    param_type: "string".to_string(),
                    description: Some("Colliding param".to_string()),
                    default: None,
                }],
                output_fields: Vec::new(),
                media_type: None,
                evidence_ids: Vec::new(),
            }],
            unknowns: Vec::new(),
        };
        let base = compile_target_to_clispec(&target);
        let enriched = enrich_clispec(&target, &base);
        assert!(
            enriched
                .global_args
                .iter()
                .any(|g| g.name == "--record-har"),
            "enriched clispec must declare --record-har"
        );
        let report = cli_anything_ir::validate_clispec(&enriched);
        assert!(
            report.valid && report.score == 100,
            "findings: {:?}",
            report.findings
        );

        let plan = build_endpoint_plan(&target.endpoints[0], 0);
        assert!(
            plan.bindings
                .iter()
                .any(|b| b.clap_long.as_deref() == Some("param-record-har")),
            "colliding --record-har param must be disambiguated: {:?}",
            plan.bindings
                .iter()
                .map(|b| b.clap_long.as_deref())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn secret_param_disambiguates_reserved_and_duplicate_flags() {
        let ep = EndpointSpec {
            command_path: "auth check".to_string(),
            description: "Check auth".to_string(),
            method: "POST".to_string(),
            path_template: "/auth".to_string(),
            effects: Effects::Idempotent,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            destructive: false,
            idempotency_header: None,
            static_headers: Vec::new(),
            params: vec![
                ParamSpec {
                    name: "secret_out".to_string(),
                    cli_flag: "--output".to_string(),
                    location: ParamLocation::Body,
                    required: true,
                    param_type: "secret".to_string(),
                    description: Some("Secret colliding with global --output".to_string()),
                    default: None,
                },
                ParamSpec {
                    name: "normal_tok".to_string(),
                    cli_flag: "--tok".to_string(),
                    location: ParamLocation::Body,
                    required: false,
                    param_type: "string".to_string(),
                    description: Some("Normal param".to_string()),
                    default: None,
                },
                ParamSpec {
                    name: "secret_tok".to_string(),
                    cli_flag: "--tok".to_string(),
                    location: ParamLocation::Body,
                    required: false,
                    param_type: "secret".to_string(),
                    description: Some("Secret colliding with normal --tok".to_string()),
                    default: None,
                },
            ],
            output_fields: Vec::new(),
            media_type: None,
            evidence_ids: Vec::new(),
        };
        let plan = build_endpoint_plan(&ep, 0);
        let longs: Vec<Option<&str>> = plan
            .bindings
            .iter()
            .map(|b| b.clap_long.as_deref())
            .collect();
        assert!(longs.contains(&Some("param-output")), "got {longs:?}");
        assert!(longs.contains(&Some("tok")), "got {longs:?}");
        assert!(longs.contains(&Some("tok-2")), "got {longs:?}");
    }

    #[test]
    fn wide_single_command_wires_fields_projection_binding() {
        let output_fields: Vec<OutputField> = (0..11)
            .map(|i| OutputField {
                name: format!("col_{i}"),
                field_type: FieldType::String,
                nullable: false,
                enum_values: Vec::new(),
                items: None,
                fields: None,
            })
            .collect();
        let ep = EndpointSpec {
            command_path: "users get".to_string(),
            description: "Get wide user".to_string(),
            method: "GET".to_string(),
            path_template: "/users/me".to_string(),
            effects: Effects::ReadOnly,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            destructive: false,
            idempotency_header: None,
            static_headers: Vec::new(),
            params: Vec::new(),
            output_fields,
            media_type: None,
            evidence_ids: Vec::new(),
        };
        assert!(is_command_reserved_flag(&ep, "fields"));
        let plan = build_endpoint_plan(&ep, 0);
        assert!(
            plan.bindings
                .iter()
                .any(|b| matches!(b.kind, BindingKind::Fields)
                    && b.clap_long.as_deref() == Some("fields")),
            "wide Single command must wire --fields binding"
        );
    }

    #[test]
    fn generated_main_suppresses_dead_code_warning_for_read_only_apk_targets() {
        let target = TargetSpec {
            schema_version: 1,
            cli_name: "apk-readonly".to_string(),
            version: "0.1.0".to_string(),
            description: "Static Android APK CLI".to_string(),
            kind: TargetKind::Android,
            policy: PolicyMode::AuthorizedDeep,
            base_url: "https://mastodon.social".to_string(),
            extra_origins: Vec::new(),
            auth: AuthFlow::None,
            auth_alternatives: Vec::new(),
            endpoints: vec![EndpointSpec {
                command_path: "timelines list".to_string(),
                description: "List timelines".to_string(),
                method: "GET".to_string(),
                path_template: "/api/v1/timelines/home".to_string(),
                effects: Effects::ReadOnly,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive: false,
                idempotency_header: None,
                static_headers: Vec::new(),
                params: Vec::new(),
                output_fields: Vec::new(),
                media_type: None,
                evidence_ids: Vec::new(),
            }],
            unknowns: Vec::new(),
        };
        let base_spec = compile_target_to_clispec(&target);
        let spec = enrich_clispec(&target, &base_spec);
        let main_rs = render_generated_main_rs(&target, &spec);
        assert!(
            main_rs.contains("#[allow(dead_code)]\n    no_input: bool,"),
            "GlobalOpts.no_input must suppress dead_code for targets with zero destructive commands"
        );
    }

    #[test]
    fn handles_reserved_global_and_control_flag_collisions_and_rust_keywords() {
        use cli_anything_ir::ParamSpec;

        let colliding_names = [
            "output",
            "quiet",
            "no-input",
            "read-only",
            "max-bytes",
            "help",
            "version",
            "dry-run",
            "yes",
            "fields",
            "idempotency-key",
            "type",
            "ref",
            "match",
            "in",
            "box",
            "move",
            "loop",
            "self",
        ];

        let mut params: Vec<ParamSpec> = colliding_names
            .iter()
            .map(|name| ParamSpec {
                default: None,
                name: (*name).to_string(),
                cli_flag: format!("--{name}"),
                location: ParamLocation::Query,
                param_type: "string".to_string(),
                required: false,
                description: Some(format!("Param {name}")),
            })
            .collect();
        // Also add a duplicate parameter name to ensure disambiguation instead of dropping.
        params.push(ParamSpec {
            default: None,
            name: "output".to_string(),
            cli_flag: "--output".to_string(),
            location: ParamLocation::Header,
            param_type: "string".to_string(),
            required: false,
            description: Some("Duplicate output header".to_string()),
        });

        let ep = EndpointSpec {
            command_path: "items delete".to_string(),
            description: "Delete items with colliding params".to_string(),
            method: "POST".to_string(),
            path_template: "/items/{id}".to_string(),
            effects: Effects::NonIdempotent,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Unbounded),
            pagination: None,
            destructive: true,
            idempotency_header: None,
            static_headers: Vec::new(),
            params,
            output_fields: Vec::new(),
            media_type: None,
            evidence_ids: Vec::new(),
        };

        let plan = build_endpoint_plan(&ep, 1);

        // Built-in control flags MUST still be bound with their canonical BindingKind!
        assert!(
            plan.bindings
                .iter()
                .any(|b| matches!(b.kind, BindingKind::DryRun)
                    && b.clap_long.as_deref() == Some("dry-run"))
        );
        assert!(
            plan.bindings.iter().any(
                |b| matches!(b.kind, BindingKind::Yes) && b.clap_long.as_deref() == Some("yes")
            )
        );
        assert!(
            plan.bindings
                .iter()
                .any(|b| matches!(b.kind, BindingKind::Fields)
                    && b.clap_long.as_deref() == Some("fields"))
        );
        assert!(
            plan.bindings
                .iter()
                .any(|b| matches!(b.kind, BindingKind::IdempotencyKey)
                    && b.clap_long.as_deref() == Some("idempotency-key"))
        );

        // Colliding API params must be namespaced to `param-*` and duplicates disambiguated.
        let param_longs: BTreeSet<&str> = plan
            .bindings
            .iter()
            .filter(|b| matches!(b.kind, BindingKind::Param { .. }))
            .filter_map(|b| b.clap_long.as_deref())
            .collect();
        assert!(param_longs.contains("param-output"));
        assert!(param_longs.contains("param-output-2"));
        assert!(param_longs.contains("param-dry-run"));
        assert!(param_longs.contains("param-yes"));
        assert!(param_longs.contains("param-fields"));
        assert!(param_longs.contains("param-idempotency-key"));

        // All field identifiers must be unique and prefixed with `arg_` (no raw Rust keyword collisions).
        let field_idents: BTreeSet<&str> = plan
            .bindings
            .iter()
            .map(|b| &plan.ident_buf[b.field_ident.clone()])
            .collect();
        assert_eq!(field_idents.len(), plan.bindings.len());
        assert!(field_idents.iter().all(|id| id.starts_with("arg_")));
    }

    #[test]
    fn render_minimal_skill_avoids_skl011_secret_argv_flags_and_passes_100_endpoint_budget() {
        use crate::skill::{SkillBudget, lint_skill, render_minimal_skill};
        use cli_anything_ir::ParamSpec;

        let mut endpoints = Vec::new();
        // First read & write & delete endpoints intentionally require secret-named argv flags!
        endpoints.push(EndpointSpec {
            command_path: "basic-auth get".to_string(),
            description: "Basic auth check".to_string(),
            method: "GET".to_string(),
            path_template: "/basic-auth/{user}/{passwd}".to_string(),
            effects: Effects::ReadOnly,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            destructive: false,
            idempotency_header: None,
            static_headers: Vec::new(),
            params: vec![
                ParamSpec {
                    default: None,
                    name: "user".to_string(),
                    cli_flag: "--user".to_string(),
                    location: ParamLocation::Path,
                    param_type: "string".to_string(),
                    required: true,
                    description: None,
                },
                ParamSpec {
                    default: None,
                    name: "passwd".to_string(),
                    cli_flag: "--passwd".to_string(),
                    location: ParamLocation::Path,
                    param_type: "string".to_string(),
                    required: true,
                    description: None,
                },
            ],
            output_fields: Vec::new(),
            media_type: None,
            evidence_ids: Vec::new(),
        });
        for i in 1..100 {
            endpoints.push(EndpointSpec {
                command_path: format!("resource-{i} list"),
                description: format!("List resource {i}"),
                method: "GET".to_string(),
                path_template: format!("/v1/resource-{i}"),
                effects: Effects::ReadOnly,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive: false,
                idempotency_header: None,
                static_headers: Vec::new(),
                params: Vec::new(),
                output_fields: Vec::new(),
                media_type: None,
                evidence_ids: Vec::new(),
            });
        }

        let target = TargetSpec {
            schema_version: 1,
            cli_name: "mega-api-cli".to_string(),
            version: "0.1.0".to_string(),
            description: "Large 100-endpoint API".to_string(),
            kind: TargetKind::Spec,
            policy: PolicyMode::CleanRoom,
            base_url: "https://api.example.com".to_string(),
            extra_origins: Vec::new(),
            auth: AuthFlow::None,
            auth_alternatives: Vec::new(),
            endpoints,
            unknowns: Vec::new(),
        };
        let base_spec = compile_target_to_clispec(&target);
        let spec = enrich_clispec(&target, &base_spec);
        let skill = render_minimal_skill(&target, &spec);
        let report = lint_skill(&skill, Some(&spec), &SkillBudget::default());

        assert!(
            report.passed,
            "SKILL.md lint findings: {:?}",
            report.findings
        );
        assert!(
            report.findings.is_empty(),
            "expected 0 findings, got {:?}",
            report.findings
        );
        assert!(report.body_words <= 200, "body_words={}", report.body_words);
        assert!(
            report.estimated_tokens <= 450,
            "tokens={}",
            report.estimated_tokens
        );
        assert!(
            !skill.contains("--passwd "),
            "must never emit secret flag in recipes"
        );
    }

    #[test]
    fn large_cli_with_shared_prefix_subcommands_passes_clippy_and_emits_unspilled_schema() {
        use std::process::Command;

        let mut endpoints = Vec::new();
        // Group with shared-prefix variants (`Get*`) that would trigger clippy::enum_variant_names
        // without #[allow(clippy::enum_variant_names)] on generated SubCmd* enums.
        for suffix in ["repos", "branches", "commits", "tags"] {
            endpoints.push(EndpointSpec {
                command_path: format!("git-provider get-{suffix}"),
                description: format!("Fetch {suffix} from the connected git provider"),
                method: "GET".to_string(),
                path_template: format!("/ipc/git-provider/get-{suffix}"),
                effects: Effects::ReadOnly,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Unbounded),
                pagination: None,
                destructive: false,
                idempotency_header: None,
                static_headers: Vec::new(),
                params: Vec::new(),
                output_fields: Vec::new(),
                media_type: None,
                evidence_ids: Vec::new(),
            });
        }

        // Add enough endpoints so clispec.v0.3.json comfortably exceeds the 65536-byte default --max-bytes.
        for i in 0..160 {
            endpoints.push(EndpointSpec {
                command_path: format!("collection-{i:03} list-items"),
                description: format!(
                    "List items in collection {i:03} with deterministic pagination and schema metadata"
                ),
                method: "GET".to_string(),
                path_template: format!("/ipc/collection-{i:03}/items"),
                effects: Effects::ReadOnly,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive: false,
                idempotency_header: None,
                static_headers: Vec::new(),
                params: Vec::new(),
                output_fields: Vec::new(),
                media_type: None,
                evidence_ids: Vec::new(),
            });
        }

        let target = TargetSpec {
            schema_version: 1,
            cli_name: "large-desk-cli".to_string(),
            version: "0.1.0".to_string(),
            description: "Large desktop CLI regression target".to_string(),
            kind: TargetKind::Desktop,
            policy: PolicyMode::CleanRoom,
            base_url: "https://localhost:8443".to_string(),
            extra_origins: Vec::new(),
            auth: AuthFlow::None,
            auth_alternatives: Vec::new(),
            endpoints,
            unknowns: Vec::new(),
        };

        let out_dir = std::env::temp_dir().join(format!(
            "cli_anything_large_schema_regression_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&out_dir);
        let artifacts = crate::generate_workspace_artifacts(&target, &out_dir)
            .expect("generate_workspace_artifacts failed");

        let clispec_bytes = std::fs::read(&artifacts.clispec_path).expect("read clispec.v0.3.json");
        assert!(
            clispec_bytes.len() > 65536,
            "expected >64 KiB clispec for spill regression, got {} bytes",
            clispec_bytes.len()
        );

        let shared_target = std::env::temp_dir().join("cli_anything_codegen_e2e_target");

        // 1. Must compile cleanly under strict clippy (-D warnings).
        let clippy = Command::new("cargo")
            .args(["clippy", "--all-targets", "--", "-D", "warnings"])
            .current_dir(&artifacts.cli_dir)
            .env("CARGO_TARGET_DIR", &shared_target)
            .output()
            .expect("failed to invoke cargo clippy");
        assert!(
            clippy.status.success(),
            "large generated crate failed clippy:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&clippy.stdout),
            String::from_utf8_lossy(&clippy.stderr)
        );

        // 2. Generated conformance tests (including embedded_schema_is_valid_clispec_v03_json) must pass.
        let test_out = Command::new("cargo")
            .args(["test"])
            .current_dir(&artifacts.cli_dir)
            .env("CARGO_TARGET_DIR", &shared_target)
            .output()
            .expect("failed to invoke cargo test");
        assert!(
            test_out.status.success(),
            "large generated crate tests failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&test_out.stdout),
            String::from_utf8_lossy(&test_out.stderr)
        );

        // 3. Running `schema` directly (with default 64 KiB --max-bytes cap) must emit full unspilled JSON.
        let bin = shared_target.join("debug").join("large-desk-cli");
        let schema_out = Command::new(&bin)
            .args(["schema"])
            .output()
            .expect("failed to run generated binary schema");
        assert!(
            schema_out.status.success(),
            "schema failed: {}",
            String::from_utf8_lossy(&schema_out.stderr)
        );
        assert!(
            schema_out.stdout.len() > 65536,
            "expected full unspilled schema >64 KiB, got {} bytes",
            schema_out.stdout.len()
        );
        let schema_val: serde_json::Value =
            serde_json::from_slice(&schema_out.stdout).expect("schema output must be valid JSON");
        assert!(
            schema_val.get("spilled").is_none(),
            "schema output must never spill to disk"
        );
        assert_eq!(schema_val["clispec"], "0.3");
        assert!(
            schema_val["commands"]
                .as_array()
                .is_some_and(|cmds| cmds.len() >= 164),
            "expected all generated commands in schema output"
        );

        let _ = std::fs::remove_dir_all(&out_dir);
    }

    fn build_auth_test_target(cli_name: &str, auth: AuthFlow) -> TargetSpec {
        TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: "Auth regression test CLI".to_string(),
            kind: TargetKind::Spec,
            policy: PolicyMode::CleanRoom,
            base_url: "https://api.example.com".to_string(),
            extra_origins: Vec::new(),
            auth,
            auth_alternatives: Vec::new(),
            endpoints: vec![EndpointSpec {
                command_path: "items create".to_string(),
                description: "Create an item".to_string(),
                method: "POST".to_string(),
                path_template: "/v1/items".to_string(),
                effects: Effects::Idempotent,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive: false,
                idempotency_header: None,
                static_headers: Vec::new(),
                params: Vec::new(),
                output_fields: Vec::new(),
                media_type: None,
                evidence_ids: Vec::new(),
            }],
            unknowns: Vec::new(),
        }
    }

    fn build_and_clippy_generated_cli(
        target: &TargetSpec,
        tag: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        use std::process::Command;

        let out_dir =
            std::env::temp_dir().join(format!("cli_anything_auth_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir);
        let artifacts = crate::generate_workspace_artifacts(target, &out_dir)
            .expect("generate_workspace_artifacts failed");
        let shared_target = std::env::temp_dir().join("cli_anything_codegen_e2e_target");

        let clippy = Command::new("cargo")
            .args(["clippy", "--all-targets", "--", "-D", "warnings"])
            .current_dir(&artifacts.cli_dir)
            .env("CARGO_TARGET_DIR", &shared_target)
            .output()
            .expect("failed to invoke cargo clippy");
        assert!(
            clippy.status.success(),
            "generated crate '{tag}' failed clippy:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&clippy.stdout),
            String::from_utf8_lossy(&clippy.stderr)
        );

        let build = Command::new("cargo")
            .args(["build"])
            .current_dir(&artifacts.cli_dir)
            .env("CARGO_TARGET_DIR", &shared_target)
            .output()
            .expect("failed to invoke cargo build");
        assert!(
            build.status.success(),
            "generated crate '{tag}' failed build:\n{}",
            String::from_utf8_lossy(&build.stderr)
        );

        let bin = shared_target
            .join("debug")
            .join(sanitize_crate_name(&target.cli_name));
        (out_dir, bin)
    }

    #[test]
    fn query_api_key_dry_run_redacts_secret_in_url() {
        use std::process::Command;

        let target = build_auth_test_target(
            "query-key-cli",
            AuthFlow::ApiKey {
                placement: ParamLocation::Query,
                name: "api_key".to_string(),
                env_var: "QUERY_KEY_CLI_API_KEY".to_string(),
            },
        );
        let (out_dir, bin) = build_and_clippy_generated_cli(&target, "query_api_key");

        let secret = "super_secret_query_token_987654";
        let out = Command::new(&bin)
            .args(["items", "create", "--dry-run", "-o", "json"])
            .env("QUERY_KEY_CLI_API_KEY", secret)
            .output()
            .expect("failed to execute --dry-run");
        assert!(
            out.status.success(),
            "dry-run failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains(secret),
            "query API key leaked in --dry-run output:\n{stdout}"
        );
        let val: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("dry-run must emit valid JSON");
        let url = val["url"].as_str().expect("dry-run url must be a string");
        assert!(
            url.contains("api_key=<REDACTED>"),
            "expected api_key=<REDACTED> in url, got: {url}"
        );

        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn custom_header_api_key_dry_run_redacts_secret() {
        use std::process::Command;

        let target = build_auth_test_target(
            "custom-hdr-cli",
            AuthFlow::ApiKey {
                placement: ParamLocation::Header,
                name: "X-Custom-Api-Secret".to_string(),
                env_var: "CUSTOM_HDR_CLI_API_KEY".to_string(),
            },
        );
        let (out_dir, bin) = build_and_clippy_generated_cli(&target, "custom_hdr_key");

        let secret = "custom_header_secret_xyz_42";
        let out = Command::new(&bin)
            .args(["items", "create", "--dry-run", "-o", "json"])
            .env("CUSTOM_HDR_CLI_API_KEY", secret)
            .output()
            .expect("failed to execute --dry-run");
        assert!(
            out.status.success(),
            "dry-run failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains(secret),
            "custom header API key leaked in --dry-run output:\n{stdout}"
        );
        let val: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("dry-run must emit valid JSON");
        let headers = val["headers"]
            .as_array()
            .expect("dry-run headers must be an array");
        let found = headers.iter().find(|h| h["name"] == "X-Custom-Api-Secret");
        assert_eq!(
            found.and_then(|h| h["value"].as_str()),
            Some("<REDACTED>"),
            "expected X-Custom-Api-Secret to be redacted, got: {headers:?}"
        );

        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn basic_auth_compiles_cleanly_encodes_on_wire_and_redacts_in_dry_run() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::process::Command;

        let auth = AuthFlow::BasicAuth {
            env_var: "BASIC_AUTH_CLI_BASIC_AUTH".to_string(),
        };
        let serialized = serde_json::to_value(&auth).expect("serialize BasicAuth");
        assert_eq!(serialized["kind"], "basic_auth");
        assert_eq!(serialized["env_var"], "BASIC_AUTH_CLI_BASIC_AUTH");

        let target = build_auth_test_target("basic-auth-cli", auth);
        let (out_dir, bin) = build_and_clippy_generated_cli(&target, "basic_auth");

        // 1. Verify --dry-run redacts Authorization as `Basic <REDACTED>` with zero secret leak.
        let dry_out = Command::new(&bin)
            .args(["items", "create", "--dry-run", "-o", "json"])
            .env("BASIC_AUTH_CLI_BASIC_AUTH", "user:pass")
            .output()
            .expect("failed to execute --dry-run");
        assert!(
            dry_out.status.success(),
            "dry-run failed: {}",
            String::from_utf8_lossy(&dry_out.stderr)
        );
        let dry_stdout = String::from_utf8_lossy(&dry_out.stdout);
        assert!(
            !dry_stdout.contains("user:pass") && !dry_stdout.contains("dXNlcjpwYXNz"),
            "basic auth credentials leaked in --dry-run:\n{dry_stdout}"
        );
        let dry_val: serde_json::Value =
            serde_json::from_slice(&dry_out.stdout).expect("dry-run must emit valid JSON");
        let headers = dry_val["headers"]
            .as_array()
            .expect("dry-run headers must be an array");
        let auth_hdr = headers
            .iter()
            .find(|h| h["name"] == "Authorization")
            .and_then(|h| h["value"].as_str());
        assert_eq!(
            auth_hdr,
            Some("Basic <REDACTED>"),
            "expected Authorization: Basic <REDACTED>, got: {headers:?}"
        );

        // 2. Verify live wire request sends `Authorization: Basic dXNlcjpwYXNz`.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local mock server");
        let addr = listener.local_addr().expect("mock server addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).expect("read request");
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            stream.write_all(resp.as_bytes()).expect("write response");
            req_text
        });

        let live_out = Command::new(&bin)
            .args(["items", "create", "-o", "json"])
            .env("BASIC_AUTH_CLI_BASE_URL", format!("http://{addr}"))
            .env("BASIC_AUTH_CLI_BASIC_AUTH", "user:pass")
            .output()
            .expect("failed to execute live request");
        assert!(
            live_out.status.success(),
            "live request failed: {}",
            String::from_utf8_lossy(&live_out.stderr)
        );
        let wire_req = server.join().expect("join mock server");
        assert!(
            wire_req.contains("Authorization: Basic dXNlcjpwYXNz\r\n"),
            "expected base64 Basic auth header on wire, got:\n{wire_req}"
        );

        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn oauth2_pkce_embeds_endpoints_and_scopes_in_auth_status_and_login_hint() {
        use std::process::Command;

        let target = build_auth_test_target(
            "oauth-pkce-cli",
            AuthFlow::OAuth2Pkce {
                authorize_url: "https://auth.example.com/oauth/authorize".to_string(),
                token_url: "https://auth.example.com/oauth/token".to_string(),
                scopes: vec!["read:items".to_string(), "write:items".to_string()],
            },
        );
        let (out_dir, bin) = build_and_clippy_generated_cli(&target, "oauth2_pkce");

        let xdg_dir = out_dir.join("xdg");
        let status_out = Command::new(&bin)
            .args(["auth", "status", "-o", "json"])
            .env("XDG_CONFIG_HOME", &xdg_dir)
            .env_remove("OAUTH_PKCE_CLI_TOKEN")
            .output()
            .expect("failed to run auth status");
        assert!(
            status_out.status.success(),
            "auth status failed: {}",
            String::from_utf8_lossy(&status_out.stderr)
        );
        let status_val: serde_json::Value =
            serde_json::from_slice(&status_out.stdout).expect("auth status JSON");
        assert_eq!(status_val["auth_kind"], "oauth2_pkce");
        assert_eq!(
            status_val["authorize_url"],
            "https://auth.example.com/oauth/authorize"
        );
        assert_eq!(
            status_val["token_url"],
            "https://auth.example.com/oauth/token"
        );
        assert_eq!(
            status_val["scopes"],
            serde_json::json!(["read:items", "write:items"])
        );

        // Also verify `auth login` remediation hint includes the OAuth2 metadata.
        let login_out = Command::new(&bin)
            .args(["auth", "login", "-o", "json"])
            .env("XDG_CONFIG_HOME", &xdg_dir)
            .env_remove("OAUTH_PKCE_CLI_TOKEN")
            .output()
            .expect("failed to run auth login");
        assert!(!login_out.status.success());
        let login_err: serde_json::Value =
            serde_json::from_slice(&login_out.stderr).expect("auth login error JSON");
        let hint = login_err["error"]["hint"]
            .as_str()
            .expect("auth login error hint must be present");
        assert!(
            hint.contains("https://auth.example.com/oauth/authorize")
                && hint.contains("https://auth.example.com/oauth/token")
                && hint.contains("read:items write:items"),
            "expected OAuth2 endpoints and scopes in auth login hint, got: {hint}"
        );

        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn posix_digit_prefixed_env_var_and_exotic_auth_multipart_sse_codegen() {
        assert_eq!(env_var_prefix("02-adyen-checkout"), "CLI_02_ADYEN_CHECKOUT");
        assert_eq!(sanitize_env_var("02_ADYEN_API_KEY"), "CLI_02_ADYEN_API_KEY");

        let target = TargetSpec {
            schema_version: 1,
            cli_name: "02-adyen-api".to_string(),
            version: "0.1.0".to_string(),
            description: "Digit-prefixed HMAC + multipart + SSE test".to_string(),
            kind: TargetKind::Spec,
            policy: PolicyMode::CleanRoom,
            base_url: "https://api.example.com".to_string(),
            extra_origins: Vec::new(),
            auth: AuthFlow::HmacSigning {
                algorithm: "AWS4-HMAC-SHA256".to_string(),
                signed_headers: vec!["host".to_string(), "x-amz-date".to_string()],
            },
            auth_alternatives: Vec::new(),
            endpoints: vec![
                EndpointSpec {
                    command_path: "files upload".to_string(),
                    description: "Upload file".to_string(),
                    method: "POST".to_string(),
                    path_template: "/v1/files".to_string(),
                    effects: Effects::NonIdempotent,
                    output_kind: OutputKind::Data,
                    cardinality: Some(Cardinality::Single),
                    pagination: None,
                    destructive: false,
                    idempotency_header: None,
                    static_headers: Vec::new(),
                    params: Vec::new(),
                    output_fields: Vec::new(),
                    media_type: Some("multipart/form-data".to_string()),
                    evidence_ids: Vec::new(),
                },
                EndpointSpec {
                    command_path: "events stream".to_string(),
                    description: "Stream SSE events".to_string(),
                    method: "GET".to_string(),
                    path_template: "/v1/events".to_string(),
                    effects: Effects::ReadOnly,
                    output_kind: OutputKind::Stream,
                    cardinality: None,
                    pagination: None,
                    destructive: false,
                    idempotency_header: None,
                    static_headers: Vec::new(),
                    params: Vec::new(),
                    output_fields: Vec::new(),
                    media_type: Some("text/event-stream".to_string()),
                    evidence_ids: Vec::new(),
                },
            ],
            unknowns: Vec::new(),
        };
        let spec = cli_anything_ir::compile_target_to_clispec(&target);
        let main_rs = render_generated_main_rs(&target, &spec);
        assert!(
            main_rs.contains(r#"const PRIMARY_AUTH_ENV: &str = "CLI_02_ADYEN_API_API_SECRET";"#)
        );
        assert!(main_rs.contains("AWS4-HMAC-SHA256"));
        assert!(main_rs.contains("multipart/form-data; boundary="));
        assert!(main_rs.contains("text/event-stream"));
        assert!(main_rs.contains("build_multipart_body"));
        assert!(main_rs.contains("X-Amz-Date"));

        let mtls_target = TargetSpec {
            auth: AuthFlow::MutualTls {
                cert_env_var: "02_MTLS_CERT".to_string(),
                key_env_var: "02_MTLS_KEY".to_string(),
            },
            ..target
        };
        let mtls_spec = cli_anything_ir::compile_target_to_clispec(&mtls_target);
        let mtls_main = render_generated_main_rs(&mtls_target, &mtls_spec);
        assert!(mtls_main.contains(r#"const PRIMARY_AUTH_ENV: &str = "CLI_02_MTLS_CERT";"#));
        assert!(mtls_main.contains(r#"const MTLS_CERT_ENV: &str = "CLI_02_MTLS_CERT";"#));
        assert!(mtls_main.contains(r#"const MTLS_KEY_ENV: &str = "CLI_02_MTLS_KEY";"#));
        assert!(mtls_main.contains("X-Mutual-Tls-Cert"));
    }

    #[test]
    fn multi_auth_fallback_status_skill_and_dry_run_redaction() {
        use crate::skill::{SkillBudget, lint_skill, render_minimal_skill};
        use std::process::Command;

        let mut target = build_auth_test_target(
            "multi-auth-cli",
            AuthFlow::OAuth2Pkce {
                authorize_url: "https://auth.example.com/authorize".to_string(),
                token_url: "https://auth.example.com/token".to_string(),
                scopes: vec!["read".to_string(), "write".to_string()],
            },
        );
        target.auth_alternatives = vec![
            AuthFlow::ApiKey {
                placement: ParamLocation::Header,
                name: "X-Custom-Bot-Key".to_string(),
                env_var: "MULTI_AUTH_CLI_BOT_KEY".to_string(),
            },
            AuthFlow::ApiKey {
                placement: ParamLocation::Query,
                name: "secret_token".to_string(),
                env_var: "MULTI_AUTH_CLI_QUERY_KEY".to_string(),
            },
            AuthFlow::BasicAuth {
                env_var: "MULTI_AUTH_CLI_BASIC_CREDS".to_string(),
            },
        ];

        let out_dir =
            std::env::temp_dir().join(format!("cli_anything_multiauth_e2e_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir);
        let artifacts = crate::generate_workspace_artifacts(&target, &out_dir)
            .expect("generate_workspace_artifacts failed");

        // Verify SKILL.md mentions alternative env vars and stays <= 200 words with zero lint findings.
        let spec_raw = std::fs::read_to_string(&artifacts.clispec_path).expect("read clispec");
        let spec: CliSpecDocument = serde_json::from_str(&spec_raw).expect("parse clispec");
        let skill_md = render_minimal_skill(&target, &spec);
        assert!(skill_md.contains("MULTI_AUTH_CLI_TOKEN"));
        assert!(skill_md.contains("MULTI_AUTH_CLI_BOT_KEY"));
        let skill_report = lint_skill(&skill_md, Some(&spec), &SkillBudget::default());
        assert!(
            skill_report.passed && skill_report.findings.is_empty(),
            "SKILL.md lint failed: {:?}",
            skill_report.findings
        );
        assert!(
            skill_report.body_words <= 200,
            "SKILL.md body exceeded 200 words: {}",
            skill_report.body_words
        );

        // Verify generated main.rs collects ALL auth headers & query params across primary + alternatives.
        let main_rs =
            std::fs::read_to_string(artifacts.cli_dir.join("src/main.rs")).expect("read main.rs");
        assert!(main_rs.contains(r#"const REDACT_AUTH_HEADERS: &[&str] = &["X-Custom-Bot-Key"];"#));
        assert!(
            main_rs.contains(r#"const REDACT_AUTH_QUERY_PARAMS: &[&str] = &["secret_token"];"#)
        );

        // Compile & pass strict clippy on the generated multi-auth CLI.
        let shared_target = std::env::temp_dir().join("cli_anything_codegen_e2e_target");
        let clippy = Command::new("cargo")
            .args(["clippy", "--all-targets", "--", "-D", "warnings"])
            .current_dir(&artifacts.cli_dir)
            .env("CARGO_TARGET_DIR", &shared_target)
            .output()
            .expect("failed to run clippy");
        assert!(
            clippy.status.success(),
            "multi-auth generated CLI failed clippy:\n{}",
            String::from_utf8_lossy(&clippy.stderr)
        );
        let build = Command::new("cargo")
            .args(["build"])
            .current_dir(&artifacts.cli_dir)
            .env("CARGO_TARGET_DIR", &shared_target)
            .output()
            .expect("failed to build");
        assert!(
            build.status.success(),
            "multi-auth generated CLI failed build:\n{}",
            String::from_utf8_lossy(&build.stderr)
        );
        let bin = shared_target.join("debug").join("multi-auth-cli");

        // 1. auth status with ONLY alternative #2 (Query ApiKey) set:
        //    authenticated=true, auth_kind="api_key", scheme="oauth2_pkce", configured=false,
        //    alternatives[1].configured=true.
        let status_out = Command::new(&bin)
            .args(["auth", "status", "-o", "json"])
            .env_remove("MULTI_AUTH_CLI_TOKEN")
            .env_remove("MULTI_AUTH_CLI_BOT_KEY")
            .env("MULTI_AUTH_CLI_QUERY_KEY", "super_secret_query_val_99")
            .env_remove("MULTI_AUTH_CLI_BASIC_CREDS")
            .output()
            .expect("run auth status");
        assert!(status_out.status.success());
        let status_txt = String::from_utf8_lossy(&status_out.stdout);
        assert!(!status_txt.contains("super_secret_query_val_99"));
        let status_val: serde_json::Value =
            serde_json::from_str(&status_txt).expect("parse auth status");
        assert_eq!(status_val["authenticated"], true);
        assert_eq!(status_val["auth_kind"], "api_key");
        assert_eq!(status_val["scheme"], "oauth2_pkce");
        assert_eq!(status_val["env_var"], "MULTI_AUTH_CLI_TOKEN");
        assert_eq!(status_val["configured"], false);
        let alts = status_val["alternatives"]
            .as_array()
            .expect("alternatives array");
        assert_eq!(alts.len(), 3);
        assert_eq!(alts[0]["scheme"], "api_key");
        assert_eq!(alts[0]["env_var"], "MULTI_AUTH_CLI_BOT_KEY");
        assert_eq!(alts[0]["configured"], false);
        assert_eq!(alts[1]["scheme"], "api_key");
        assert_eq!(alts[1]["env_var"], "MULTI_AUTH_CLI_QUERY_KEY");
        assert_eq!(alts[1]["configured"], true);
        assert_eq!(alts[2]["scheme"], "basic_auth");
        assert_eq!(alts[2]["env_var"], "MULTI_AUTH_CLI_BASIC_CREDS");
        assert_eq!(alts[2]["configured"], false);

        // 2. --dry-run with Header ApiKey fallback (primary unset) must apply & redact X-Custom-Bot-Key.
        let dry_hdr = Command::new(&bin)
            .args(["items", "create", "--dry-run", "-o", "json"])
            .env_remove("MULTI_AUTH_CLI_TOKEN")
            .env("MULTI_AUTH_CLI_BOT_KEY", "bot_secret_header_value_42")
            .env("MULTI_AUTH_CLI_QUERY_KEY", "query_secret_value_42")
            .output()
            .expect("run dry-run header fallback");
        assert!(dry_hdr.status.success());
        let dry_hdr_txt = String::from_utf8_lossy(&dry_hdr.stdout);
        assert!(!dry_hdr_txt.contains("bot_secret_header_value_42"));
        assert!(!dry_hdr_txt.contains("query_secret_value_42"));
        let dry_hdr_val: serde_json::Value =
            serde_json::from_str(&dry_hdr_txt).expect("parse dry-run");
        let hdrs = dry_hdr_val["headers"].as_array().expect("headers");
        assert!(
            hdrs.iter()
                .any(|h| h["name"] == "X-Custom-Bot-Key" && h["value"] == "<REDACTED>"),
            "expected redacted X-Custom-Bot-Key, got: {hdrs:?}"
        );

        // 3. --dry-run with Query ApiKey fallback (primary & alt0 unset) must apply & redact secret_token.
        let dry_q = Command::new(&bin)
            .args(["items", "create", "--dry-run", "-o", "json"])
            .env_remove("MULTI_AUTH_CLI_TOKEN")
            .env_remove("MULTI_AUTH_CLI_BOT_KEY")
            .env("MULTI_AUTH_CLI_QUERY_KEY", "query_secret_value_77")
            .output()
            .expect("run dry-run query fallback");
        assert!(dry_q.status.success());
        let dry_q_txt = String::from_utf8_lossy(&dry_q.stdout);
        assert!(!dry_q_txt.contains("query_secret_value_77"));
        let dry_q_val: serde_json::Value = serde_json::from_str(&dry_q_txt).expect("parse dry-run");
        assert!(
            dry_q_val["url"]
                .as_str()
                .is_some_and(|u| u.contains("secret_token=<REDACTED>")),
            "expected redacted query key in url, got: {}",
            dry_q_val["url"]
        );

        // 4. --dry-run with BasicAuth fallback (all earlier unset) must apply & redact Basic header.
        let dry_basic = Command::new(&bin)
            .args(["items", "create", "--dry-run", "-o", "json"])
            .env_remove("MULTI_AUTH_CLI_TOKEN")
            .env_remove("MULTI_AUTH_CLI_BOT_KEY")
            .env_remove("MULTI_AUTH_CLI_QUERY_KEY")
            .env("MULTI_AUTH_CLI_BASIC_CREDS", "alice:super_secret_pw")
            .output()
            .expect("run dry-run basic fallback");
        assert!(dry_basic.status.success());
        let dry_basic_txt = String::from_utf8_lossy(&dry_basic.stdout);
        assert!(!dry_basic_txt.contains("super_secret_pw"));
        let dry_basic_val: serde_json::Value =
            serde_json::from_str(&dry_basic_txt).expect("parse dry-run");
        let basic_hdrs = dry_basic_val["headers"].as_array().expect("headers");
        assert!(
            basic_hdrs
                .iter()
                .any(|h| h["name"] == "Authorization" && h["value"] == "Basic <REDACTED>"),
            "expected redacted Basic Authorization header, got: {basic_hdrs:?}"
        );

        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn generated_cli_emits_build_mode_ndjson_cap_and_idempotency_key() {
        use cli_anything_ir::{
            AuthFlow, Cardinality, Effects, EndpointSpec, OutputKind, PolicyMode, TargetKind,
            TargetSpec, compile_target_to_clispec,
        };

        let target = TargetSpec {
            schema_version: 1,
            cli_name: "hygiene-demo".to_string(),
            version: "0.2.0".to_string(),
            description: "Hygiene verification target".to_string(),
            kind: TargetKind::Web,
            policy: PolicyMode::CleanRoom,
            base_url: "https://api.example.com".to_string(),
            extra_origins: Vec::new(),
            auth: AuthFlow::None,
            auth_alternatives: Vec::new(),
            endpoints: vec![
                EndpointSpec {
                    command_path: "orders create".to_string(),
                    description: "Create an order".to_string(),
                    method: "POST".to_string(),
                    path_template: "/v1/orders".to_string(),
                    effects: Effects::NonIdempotent,
                    output_kind: OutputKind::Data,
                    cardinality: Some(Cardinality::Single),
                    pagination: None,
                    destructive: false,
                    idempotency_header: None,
                    media_type: None,
                    params: Vec::new(),
                    static_headers: Vec::new(),
                    output_fields: Vec::new(),
                    evidence_ids: Vec::new(),
                },
                EndpointSpec {
                    command_path: "orders list".to_string(),
                    description: "List orders".to_string(),
                    method: "GET".to_string(),
                    path_template: "/v1/orders".to_string(),
                    effects: Effects::ReadOnly,
                    output_kind: OutputKind::Data,
                    cardinality: Some(Cardinality::Bounded),
                    pagination: None,
                    destructive: false,
                    idempotency_header: None,
                    media_type: None,
                    params: Vec::new(),
                    static_headers: Vec::new(),
                    output_fields: Vec::new(),
                    evidence_ids: Vec::new(),
                },
            ],
            unknowns: Vec::new(),
        };

        let spec = enrich_clispec(&target, &compile_target_to_clispec(&target));
        let main_rs = render_generated_main_rs(&target, &spec);

        // 1. version subcommand emits build_mode beside version
        assert!(main_rs.contains("#[command(name = \"version\")]"));
        assert!(main_rs.contains("fn handle_version()"));
        assert!(main_rs.contains("\"build_mode\": runtime::build_mode()"));
        assert!(main_rs.contains("pub fn build_mode() -> &'static str"));

        // 2. pre-parse json_requested, NO_TUI / NO_MOTION / REDUCED_MOTION, and 1 MiB NDJSON cap
        assert!(main_rs.contains("pub fn json_requested(raw_argv: &[String]) -> bool"));
        assert!(main_rs.contains("long = \"plain\""));
        assert!(main_rs.contains("long = \"no-color\""));
        assert!(main_rs.contains("long = \"images\""));
        assert!(main_rs.contains("long = \"kitty-images\""));
        assert!(main_rs.contains("long = \"cookie-jar\""));
        assert!(main_rs.contains("fn apply_user_session_cookies"));
        assert!(main_rs.contains("image-webp") || main_rs.contains("WebPDecoder"));
        assert!(main_rs.contains("User-Agent: cli-anything/0.1"));
        assert!(main_rs.contains("fn kitty_transmit"));
        assert!(main_rs.contains("fn render_plain"));
        assert!(main_rs.contains("NO_TUI"));
        assert!(main_rs.contains("NO_MOTION"));
        assert!(main_rs.contains("REDUCED_MOTION"));
        assert!(main_rs.contains("pub const MAX_NDJSON_LINE_BYTES: usize = 1_048_576;"));
        assert!(main_rs.contains("fn emit_ndjson_line(item: &Value)"));
        assert!(main_rs.contains("pub fn emit_stream_bounded(text: &str)"));

        // 3. NonIdempotent endpoint emits optional --idempotency-key forwarding Idempotency-Key
        assert!(main_rs.contains("long = \"idempotency-key\""));
        assert!(main_rs.contains("\"Idempotency-Key\""));
    }
}
