use cli_anything_evidence::ErrorKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// `clispec` v0.3 schema document (<https://clispec.dev/>).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CliSpecDocument {
    pub clispec: String,
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub output: OutputDefaults,
    pub global_args: Vec<GlobalArg>,
    pub commands: Vec<CommandSpec>,
    pub errors: Vec<ErrorSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outcomes: Vec<OutcomeSpec>,
}

/// Declared TTY vs piped default output formats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputDefaults {
    pub tty: String,
    pub piped: String,
}

impl Default for OutputDefaults {
    fn default() -> Self {
        Self {
            tty: "text".to_string(),
            piped: "json".to_string(),
        }
    }
}

/// Global argument accepted before the command path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GlobalArg {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short: Option<String>,
    #[serde(rename = "type")]
    pub arg_type: String,
    #[serde(rename = "enum", default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
    pub description: String,
}

/// Axis 1: What stdout carries (`data`, `stream`, or `opaque`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputKind {
    #[default]
    Data,
    Stream,
    Opaque,
}

/// Axis 2: Retry & side-effect semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effects {
    ReadOnly,
    Idempotent,
    NonIdempotent,
}

/// Axis 3: Record cardinality for `data` commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cardinality {
    Single,
    Bounded,
    Unbounded,
}

/// Pagination strategy declared on `unbounded` commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaginationStyle {
    Cursor,
    Offset,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaginationSpec {
    pub style: PaginationStyle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_arg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset_arg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_arg: Option<String>,
}

/// Argument accepted by an individual command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArgSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short: Option<String>,
    #[serde(rename = "type")]
    pub arg_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Closed set of `clispec` v0.3 output field types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    String,
    Integer,
    Number,
    Boolean,
    Object,
    Array,
}

/// Element specification for array output fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldItems {
    #[serde(rename = "type")]
    pub field_type: FieldType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<OutputField>>,
}

/// Typed field description for one structured record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutputField {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: FieldType,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nullable: bool,
    #[serde(rename = "enum", default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Box<FieldItems>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<OutputField>>,
}

/// Flat invocable command entry in `clispec` v0.3.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub name: String,
    pub description: String,
    pub effects: Effects,
    #[serde(default)]
    pub output_kind: OutputKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cardinality: Option<Cardinality>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields_arg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_bypass_arg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key_arg: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub requires_tty: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<ArgSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_fields: Vec<OutputField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_schema: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Top-level declared error kind mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorSpec {
    pub kind: String,
    pub exit_code: i32,
    pub retryable: bool,
    pub description: String,
}

/// Non-error non-zero exit status (e.g., `diff` or `drift` finding differences).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeSpec {
    pub code: i32,
    pub name: String,
    pub description: String,
}

impl CliSpecDocument {
    /// Generates standard `ErrorSpec` entries from the canonical [`ErrorKind`] table.
    pub fn standard_errors() -> Vec<ErrorSpec> {
        ErrorKind::ALL
            .iter()
            .map(|&k| ErrorSpec {
                kind: k.as_str().to_string(),
                exit_code: k.exit_code(),
                retryable: k.retryable(),
                description: k.description().to_string(),
            })
            .collect()
    }

    /// Standard global args shared across `cli-anything` and generated CLIs.
    pub fn standard_global_args() -> Vec<GlobalArg> {
        vec![
            GlobalArg {
                name: "--output".to_string(),
                short: Some("-o".to_string()),
                arg_type: "string".to_string(),
                enum_values: vec![
                    "auto".to_string(),
                    "text".to_string(),
                    "json".to_string(),
                    "ndjson".to_string(),
                    "yaml".to_string(),
                    "toon".to_string(),
                ],
                default: Some(serde_json::Value::String("auto".to_string())),
                description: "Output format; auto emits text on TTY and JSON when piped".to_string(),
            },
            GlobalArg {
                name: "--quiet".to_string(),
                short: Some("-q".to_string()),
                arg_type: "boolean".to_string(),
                enum_values: Vec::new(),
                default: Some(serde_json::Value::Bool(false)),
                description: "Suppress non-error diagnostics on stderr".to_string(),
            },
            GlobalArg {
                name: "--no-input".to_string(),
                short: None,
                arg_type: "boolean".to_string(),
                enum_values: Vec::new(),
                default: Some(serde_json::Value::Bool(false)),
                description: "Force non-interactive mode even on a TTY".to_string(),
            },
            GlobalArg {
                name: "--read-only".to_string(),
                short: None,
                arg_type: "boolean".to_string(),
                enum_values: Vec::new(),
                default: Some(serde_json::Value::Bool(false)),
                description: "Block any mutating command before execution".to_string(),
            },
        ]
    }

    /// Principle 2 & 6: filters `commands` to a subtree while retaining top-level metadata.
    pub fn filter_subtree(&self, path_prefix: &str) -> Self {
        let trimmed = path_prefix.trim();
        if trimmed.is_empty() {
            return self.clone();
        }
        let with_space = format!("{trimmed} ");
        let commands = self
            .commands
            .iter()
            .filter(|cmd| cmd.name == trimmed || cmd.name.starts_with(&with_space))
            .cloned()
            .collect();
        Self {
            clispec: self.clispec.clone(),
            name: self.name.clone(),
            version: self.version.clone(),
            description: self.description.clone(),
            output: self.output.clone(),
            global_args: self.global_args.clone(),
            commands,
            errors: self.errors.clone(),
            outcomes: self.outcomes.clone(),
        }
    }
}

/// Severity of a conformance check finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
}

/// Single diagnostic produced by [`validate_clispec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceFinding {
    pub code: String,
    pub severity: Severity,
    pub path: String,
    pub message: String,
}

/// Full 3-layer conformance report (Schema + Referential Integrity + Advisory Lints).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceReport {
    pub valid: bool,
    pub score: u8,
    pub error_count: usize,
    pub warning_count: usize,
    pub findings: Vec<ConformanceFinding>,
}

/// Validates a [`CliSpecDocument`] against `clispec` v0.3 Core, Capability, Referential, and Lint rules.
pub fn validate_clispec(doc: &CliSpecDocument) -> ConformanceReport {
    let mut findings = Vec::new();

    if doc.clispec != "0.3" {
        findings.push(ConformanceFinding {
            code: "SPEC001".to_string(),
            severity: Severity::Error,
            path: "$.clispec".to_string(),
            message: format!("expected clispec version '0.3', found '{}'", doc.clispec),
        });
    }

    if doc.name.trim().is_empty() {
        findings.push(ConformanceFinding {
            code: "SPEC002".to_string(),
            severity: Severity::Error,
            path: "$.name".to_string(),
            message: "tool name must not be empty".to_string(),
        });
    }

    let has_output_flag = doc
        .global_args
        .iter()
        .any(|g| g.name == "--output" || g.name == "--format");
    if !has_output_flag {
        findings.push(ConformanceFinding {
            code: "SPEC003".to_string(),
            severity: Severity::Error,
            path: "$.global_args".to_string(),
            message: "global_args must declare '--output' or '--format'".to_string(),
        });
    }

    for garg in &doc.global_args {
        if let Some(def) = &garg.default {
            validate_arg_default(
                || format!("$.global_args[{}].default", garg.name),
                &garg.arg_type,
                def,
                &mut findings,
            );
        }
    }
    let mut error_kinds: HashSet<&str> = HashSet::with_capacity(doc.errors.len());
    let mut first_valid_code: [Option<&str>; 126] = [None; 126];
    let mut first_other_code: BTreeMap<i32, &str> = BTreeMap::new();
    let mut dup_error_codes: BTreeMap<i32, Vec<&str>> = BTreeMap::new();

    for err in &doc.errors {
        error_kinds.insert(err.kind.as_str());
        if (1..=125).contains(&err.exit_code) {
            let slot = &mut first_valid_code[err.exit_code as usize];
            if let Some(prev) = *slot {
                dup_error_codes
                    .entry(err.exit_code)
                    .or_insert_with(|| vec![prev])
                    .push(err.kind.as_str());
            } else {
                *slot = Some(err.kind.as_str());
            }
        } else {
            findings.push(ConformanceFinding {
                code: "SPEC004".to_string(),
                severity: Severity::Error,
                path: format!("$.errors[{}]", err.kind),
                message: format!("error exit_code {} must be in 1..=125", err.exit_code),
            });
            if let Some(&prev) = first_other_code.get(&err.exit_code) {
                dup_error_codes
                    .entry(err.exit_code)
                    .or_insert_with(|| vec![prev])
                    .push(err.kind.as_str());
            } else {
                first_other_code.insert(err.exit_code, err.kind.as_str());
            }
        }
    }

    for (code, kinds) in &dup_error_codes {
        findings.push(ConformanceFinding {
            code: "LINT001".to_string(),
            severity: Severity::Warning,
            path: "$.errors".to_string(),
            message: format!(
                "exit_code {code} is shared by multiple error kinds: {}",
                kinds.join(", ")
            ),
        });
    }

    if !doc.outcomes.is_empty() {
        let mut outcome_codes = BTreeSet::new();
        for outcome in &doc.outcomes {
            if !outcome_codes.insert(outcome.code) {
                findings.push(ConformanceFinding {
                    code: "SPEC005".to_string(),
                    severity: Severity::Error,
                    path: format!("$.outcomes[{}]", outcome.name),
                    message: format!("duplicate outcome exit code {}", outcome.code),
                });
            }
            let claimed_by_error = if (1..=125).contains(&outcome.code) {
                first_valid_code[outcome.code as usize].is_some()
            } else {
                first_other_code.contains_key(&outcome.code)
            };
            if claimed_by_error {
                findings.push(ConformanceFinding {
                    code: "SPEC006".to_string(),
                    severity: Severity::Error,
                    path: format!("$.outcomes[{}]", outcome.name),
                    message: format!(
                        "exit code {} is claimed by both an outcome and an error kind",
                        outcome.code
                    ),
                });
            }
        }
    }

    if doc.commands.is_empty() {
        findings.push(ConformanceFinding {
            code: "SPEC007".to_string(),
            severity: Severity::Error,
            path: "$.commands".to_string(),
            message: "commands list must not be empty".to_string(),
        });
    }

    let mut seen_commands: HashSet<&str> = HashSet::with_capacity(doc.commands.len());
    let mut has_schema_cmd = false;

    for cmd in &doc.commands {
        let cpath = || format!("$.commands[{}]", cmd.name);
        if cmd.name == "schema" {
            has_schema_cmd = true;
        }
        if cmd.name.trim().is_empty() || cmd.name.contains("  ") || cmd.name != cmd.name.trim() {
            findings.push(ConformanceFinding {
                code: "SPEC008".to_string(),
                severity: Severity::Error,
                path: cpath(),
                message: format!("malformed command path '{}'", cmd.name),
            });
        }
        if !seen_commands.insert(cmd.name.as_str()) {
            findings.push(ConformanceFinding {
                code: "SPEC009".to_string(),
                severity: Severity::Error,
                path: cpath(),
                message: format!("duplicate command name '{}'", cmd.name),
            });
        }
        if cmd.description.trim().is_empty() {
            findings.push(ConformanceFinding {
                code: "SPEC010".to_string(),
                severity: Severity::Error,
                path: cpath(),
                message: "command description must not be empty".to_string(),
            });
        }

        let arg_exists = |arg: &str| {
            cmd.args.iter().any(|a| a.name == arg) || doc.global_args.iter().any(|g| g.name == arg)
        };

        // Output kind key exclusivity and capability rules.
        match cmd.output_kind {
            OutputKind::Data => {
                if cmd.stream_format.is_some() {
                    findings.push(ConformanceFinding {
                        code: "SPEC011".to_string(),
                        severity: Severity::Error,
                        path: cpath(),
                        message: "data command must not declare stream_format".to_string(),
                    });
                }
                if cmd.media_type.is_some() {
                    findings.push(ConformanceFinding {
                        code: "SPEC012".to_string(),
                        severity: Severity::Error,
                        path: cpath(),
                        message: "data command must not declare media_type".to_string(),
                    });
                }
                if cmd.output_fields.is_empty() && cmd.stdout_schema.is_none() {
                    findings.push(ConformanceFinding {
                        code: "SPEC013".to_string(),
                        severity: Severity::Error,
                        path: cpath(),
                        message: "data command must declare output_fields or stdout_schema"
                            .to_string(),
                    });
                }
                match cmd.cardinality {
                    None => findings.push(ConformanceFinding {
                        code: "SPEC014".to_string(),
                        severity: Severity::Error,
                        path: cpath(),
                        message: "data command must declare cardinality".to_string(),
                    }),
                    Some(Cardinality::Unbounded) => {
                        match &cmd.pagination {
                            None => findings.push(ConformanceFinding {
                                code: "SPEC015".to_string(),
                                severity: Severity::Error,
                                path: cpath(),
                                message: "unbounded command must declare pagination".to_string(),
                            }),
                            Some(pag) => {
                                validate_pagination(&cmd.name, pag, &arg_exists, &mut findings);
                            }
                        }
                        match &cmd.fields_arg {
                            None => findings.push(ConformanceFinding {
                                code: "SPEC016".to_string(),
                                severity: Severity::Error,
                                path: cpath(),
                                message: "unbounded command must declare fields_arg".to_string(),
                            }),
                            Some(farg) if !arg_exists(farg) => findings.push(ConformanceFinding {
                                code: "SPEC017".to_string(),
                                severity: Severity::Error,
                                path: cpath(),
                                message: format!(
                                    "fields_arg '{farg}' is not declared in args or global_args"
                                ),
                            }),
                            _ => {}
                        }
                    }
                    Some(Cardinality::Single | Cardinality::Bounded) => {
                        if cmd.output_fields.len() > 10 && cmd.fields_arg.is_none() {
                            findings.push(ConformanceFinding {
                                code: "LINT002".to_string(),
                                severity: Severity::Warning,
                                path: cpath(),
                                message: "wide record (>10 output_fields) should consider --fields"
                                    .to_string(),
                            });
                        }
                    }
                }
            }
            OutputKind::Stream => {
                if cmd.cardinality.is_some()
                    || cmd.pagination.is_some()
                    || cmd.media_type.is_some()
                {
                    findings.push(ConformanceFinding {
                        code: "SPEC018".to_string(),
                        severity: Severity::Error,
                        path: cpath(),
                        message:
                            "stream command must not declare cardinality, pagination, or media_type"
                                .to_string(),
                    });
                }
            }
            OutputKind::Opaque => {
                if cmd.media_type.is_none() {
                    findings.push(ConformanceFinding {
                        code: "SPEC019".to_string(),
                        severity: Severity::Error,
                        path: cpath(),
                        message: "opaque command must declare media_type".to_string(),
                    });
                }
                if cmd.cardinality.is_some()
                    || cmd.pagination.is_some()
                    || cmd.stream_format.is_some()
                    || !cmd.output_fields.is_empty()
                {
                    findings.push(ConformanceFinding {
                        code: "SPEC020".to_string(),
                        severity: Severity::Error,
                        path: cpath(),
                        message: "opaque command must not declare cardinality, pagination, stream_format, or output_fields".to_string(),
                    });
                }
            }
        }

        // Referential checks on confirmation, idempotency, TTY, and error kinds.
        if let Some(barg) = &cmd.confirmation_bypass_arg {
            if !arg_exists(barg) {
                findings.push(ConformanceFinding {
                    code: "SPEC021".to_string(),
                    severity: Severity::Error,
                    path: cpath(),
                    message: format!(
                        "confirmation_bypass_arg '{barg}' not found in args or global_args"
                    ),
                });
            }
            if !error_kinds.contains("confirmation_required") {
                findings.push(ConformanceFinding {
                    code: "SPEC022".to_string(),
                    severity: Severity::Error,
                    path: cpath(),
                    message:
                        "confirmation_bypass_arg requires 'confirmation_required' in top-level errors"
                            .to_string(),
                });
            }
        }

        if cmd.requires_tty && !error_kinds.contains("tty_required") {
            findings.push(ConformanceFinding {
                code: "SPEC023".to_string(),
                severity: Severity::Error,
                path: cpath(),
                message: "requires_tty requires 'tty_required' in top-level errors".to_string(),
            });
        }

        if let Some(iarg) = &cmd.idempotency_key_arg {
            if cmd.effects == Effects::ReadOnly {
                findings.push(ConformanceFinding {
                    code: "SPEC024".to_string(),
                    severity: Severity::Error,
                    path: cpath(),
                    message: "read_only command must not declare idempotency_key_arg".to_string(),
                });
            }
            if !arg_exists(iarg) {
                findings.push(ConformanceFinding {
                    code: "SPEC025".to_string(),
                    severity: Severity::Error,
                    path: cpath(),
                    message: format!(
                        "idempotency_key_arg '{iarg}' not found in args or global_args"
                    ),
                });
            }
        } else if cmd.effects == Effects::NonIdempotent {
            findings.push(ConformanceFinding {
                code: "LINT003".to_string(),
                severity: Severity::Warning,
                path: cpath(),
                message: "non_idempotent command has no idempotency_key_arg".to_string(),
            });
        }

        for err_ref in &cmd.errors {
            if !error_kinds.contains(err_ref.as_str()) {
                findings.push(ConformanceFinding {
                    code: "SPEC026".to_string(),
                    severity: Severity::Error,
                    path: cpath(),
                    message: format!(
                        "dangling error reference '{err_ref}' not declared in top-level errors"
                    ),
                });
            }
        }

        for arg in &cmd.args {
            if let Some(def) = &arg.default {
                validate_arg_default(
                    || format!("$.commands[{}].args[{}].default", cmd.name, arg.name),
                    &arg.arg_type,
                    def,
                    &mut findings,
                );
            }
        }

        for field in &cmd.output_fields {
            validate_output_field(&cmd.name, field, &mut findings);
        }
    }

    if !has_schema_cmd {
        findings.push(ConformanceFinding {
            code: "SPEC027".to_string(),
            severity: Severity::Error,
            path: "$.commands".to_string(),
            message: "tool must expose a 'schema' command".to_string(),
        });
    }

    let error_count = findings.iter().filter(|f| f.severity == Severity::Error).count();
    let warning_count = findings.iter().filter(|f| f.severity == Severity::Warning).count();
    let penalty = (error_count * 15).saturating_add(warning_count * 3);
    let score = 100u8.saturating_sub(penalty.min(100) as u8);

    ConformanceReport {
        valid: error_count == 0,
        score,
        error_count,
        warning_count,
        findings,
    }
}

fn validate_pagination<F: Fn(&str) -> bool>(
    cmd_name: &str,
    pag: &PaginationSpec,
    arg_exists: &F,
    findings: &mut Vec<ConformanceFinding>,
) {
    let cpath = || format!("$.commands[{cmd_name}]");
    match pag.style {
        PaginationStyle::None => findings.push(ConformanceFinding {
            code: "SPEC028".to_string(),
            severity: Severity::Error,
            path: cpath(),
            message: "unbounded command cannot use pagination style 'none'".to_string(),
        }),
        PaginationStyle::Cursor => {
            if pag.cursor_field.is_none() {
                findings.push(ConformanceFinding {
                    code: "SPEC029".to_string(),
                    severity: Severity::Error,
                    path: cpath(),
                    message: "cursor pagination requires cursor_field".to_string(),
                });
            }
            match &pag.cursor_arg {
                None => findings.push(ConformanceFinding {
                    code: "SPEC030".to_string(),
                    severity: Severity::Error,
                    path: cpath(),
                    message: "cursor pagination requires cursor_arg".to_string(),
                }),
                Some(arg) if !arg_exists(arg) => findings.push(ConformanceFinding {
                    code: "SPEC031".to_string(),
                    severity: Severity::Error,
                    path: cpath(),
                    message: format!("cursor_arg '{arg}' not declared in args or global_args"),
                }),
                _ => {}
            }
        }
        PaginationStyle::Offset => match &pag.offset_arg {
            None => findings.push(ConformanceFinding {
                code: "SPEC032".to_string(),
                severity: Severity::Error,
                path: cpath(),
                message: "offset pagination requires offset_arg".to_string(),
            }),
            Some(arg) if !arg_exists(arg) => findings.push(ConformanceFinding {
                code: "SPEC033".to_string(),
                severity: Severity::Error,
                path: cpath(),
                message: format!("offset_arg '{arg}' not declared in args or global_args"),
            }),
            _ => {}
        },
    }
    if pag.style != PaginationStyle::None {
        match &pag.limit_arg {
            None => findings.push(ConformanceFinding {
                code: "SPEC034".to_string(),
                severity: Severity::Error,
                path: cpath(),
                message: "pagination requires limit_arg".to_string(),
            }),
            Some(arg) if !arg_exists(arg) => findings.push(ConformanceFinding {
                code: "SPEC035".to_string(),
                severity: Severity::Error,
                path: cpath(),
                message: format!("limit_arg '{arg}' not declared in args or global_args"),
            }),
            _ => {}
        }
    }
}

fn validate_output_field(
    cmd_name: &str,
    field: &OutputField,
    findings: &mut Vec<ConformanceFinding>,
) {
    if field.field_type == FieldType::Array && field.items.is_none() {
        findings.push(ConformanceFinding {
            code: "SPEC036".to_string(),
            severity: Severity::Error,
            path: format!("$.commands[{cmd_name}].output_fields.{}", field.name),
            message: "array output field must declare 'items'".to_string(),
        });
    }
    if field.field_type != FieldType::Array && field.items.is_some() {
        findings.push(ConformanceFinding {
            code: "SPEC037".to_string(),
            severity: Severity::Error,
            path: format!("$.commands[{cmd_name}].output_fields.{}", field.name),
            message: "non-array output field must not declare 'items'".to_string(),
        });
    }
    if field.field_type != FieldType::Object && field.fields.is_some() {
        findings.push(ConformanceFinding {
            code: "SPEC038".to_string(),
            severity: Severity::Error,
            path: format!("$.commands[{cmd_name}].output_fields.{}", field.name),
            message: "non-object output field must not declare 'fields'".to_string(),
        });
    }
    if let Some(children) = &field.fields {
        for child in children {
            validate_output_field(cmd_name, child, findings);
        }
    }
    if let Some(items) = &field.items {
        if items.field_type != FieldType::Object && items.fields.is_some() {
            findings.push(ConformanceFinding {
                code: "SPEC038".to_string(),
                severity: Severity::Error,
                path: format!("$.commands[{cmd_name}].output_fields.{}.items", field.name),
                message: "non-object array items must not declare 'fields'".to_string(),
            });
        }
        if let Some(children) = &items.fields {
            for child in children {
                validate_output_field(cmd_name, child, findings);
            }
        }
    }
}

/// Minimum IEEE-754 double-precision safe integer (`-(2^53)`).
pub const IEEE754_SAFE_INT_MIN: i64 = -(1_i64 << 53);

/// Maximum IEEE-754 double-precision safe integer (`2^53`).
pub const IEEE754_SAFE_INT_MAX: i64 = 1_i64 << 53;

/// Returns `true` if `s` matches parser-valid non-negative duration syntax `^\d+(ms|s|m|h|d)$`.
pub fn is_valid_duration_syntax(s: &str) -> bool {
    let digits = if let Some(d) = s.strip_suffix("ms") {
        d
    } else if let Some(d) = s
        .strip_suffix('s')
        .or_else(|| s.strip_suffix('m'))
        .or_else(|| s.strip_suffix('h'))
        .or_else(|| s.strip_suffix('d'))
    {
        d
    } else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_non_finite_float_string(s: &str) -> bool {
    let t = s.trim();
    t.eq_ignore_ascii_case("nan")
        || t.eq_ignore_ascii_case("+nan")
        || t.eq_ignore_ascii_case("-nan")
        || t.eq_ignore_ascii_case("inf")
        || t.eq_ignore_ascii_case("+inf")
        || t.eq_ignore_ascii_case("-inf")
        || t.eq_ignore_ascii_case("infinity")
        || t.eq_ignore_ascii_case("+infinity")
        || t.eq_ignore_ascii_case("-infinity")
}

fn validate_arg_default<F: Fn() -> String>(
    make_path: F,
    arg_type: &str,
    default: &serde_json::Value,
    findings: &mut Vec<ConformanceFinding>,
) {
    let ty = arg_type.trim();

    // 1. Float/number non-finite check (NaN / ±Inf).
    match default {
        serde_json::Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && !f.is_finite()
            {
                findings.push(ConformanceFinding {
                    code: "SPEC039".to_string(),
                    severity: Severity::Error,
                    path: make_path(),
                    message: format!("non-finite float default '{n}' (NaN/Inf) is forbidden"),
                });
            }
            // 2. IEEE-754 safe integer range check [-(2^53), 2^53].
            if let Some(i) = n.as_i64() {
                if !(IEEE754_SAFE_INT_MIN..=IEEE754_SAFE_INT_MAX).contains(&i) {
                    findings.push(ConformanceFinding {
                        code: "SPEC040".to_string(),
                        severity: Severity::Error,
                        path: make_path(),
                        message: format!(
                            "integer default {i} is outside IEEE-754 safe integer range [{IEEE754_SAFE_INT_MIN}, {IEEE754_SAFE_INT_MAX}]"
                        ),
                    });
                }
            } else if let Some(u) = n.as_u64()
                && u > IEEE754_SAFE_INT_MAX as u64
            {
                findings.push(ConformanceFinding {
                    code: "SPEC040".to_string(),
                    severity: Severity::Error,
                    path: make_path(),
                    message: format!(
                        "integer default {u} exceeds IEEE-754 safe integer maximum {IEEE754_SAFE_INT_MAX}"
                    ),
                });
            }
        }
        serde_json::Value::String(s)
            if (ty.eq_ignore_ascii_case("number")
                || ty.eq_ignore_ascii_case("float")
                || ty.eq_ignore_ascii_case("double")
                || ty.eq_ignore_ascii_case("f32")
                || ty.eq_ignore_ascii_case("f64"))
                && is_non_finite_float_string(s) =>
        {
            findings.push(ConformanceFinding {
                code: "SPEC039".to_string(),
                severity: Severity::Error,
                path: make_path(),
                message: format!("non-finite float default '{s}' (NaN/Inf) is forbidden"),
            });
        }
        _ => {}
    }

    // 3. Duration-typed default syntax check: ^\d+(ms|s|m|h|d)$
    if ty.eq_ignore_ascii_case("duration") {
        let valid = default.as_str().is_some_and(is_valid_duration_syntax);
        if !valid {
            findings.push(ConformanceFinding {
                code: "SPEC041".to_string(),
                severity: Severity::Error,
                path: make_path(),
                message: format!(
                    "duration default '{default}' must be a non-negative duration string matching ^\\d+(ms|s|m|h|d)$"
                ),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_valid_doc() -> CliSpecDocument {
        CliSpecDocument {
            clispec: "0.3".to_string(),
            name: "demo".to_string(),
            version: "0.1.0".to_string(),
            description: Some("Demo CLI".to_string()),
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
                    args: vec![],
                    output_fields: vec![],
                    stdout_schema: Some(serde_json::json!({})),
                    errors: vec!["usage".to_string()],
                },
                CommandSpec {
                    name: "items list".to_string(),
                    description: "List items".to_string(),
                    effects: Effects::ReadOnly,
                    output_kind: OutputKind::Data,
                    cardinality: Some(Cardinality::Unbounded),
                    pagination: Some(PaginationSpec {
                        style: PaginationStyle::Cursor,
                        cursor_field: Some("next_cursor".to_string()),
                        cursor_arg: Some("--cursor".to_string()),
                        offset_arg: None,
                        limit_arg: Some("--limit".to_string()),
                    }),
                    fields_arg: Some("--fields".to_string()),
                    stream_format: None,
                    media_type: None,
                    confirmation_bypass_arg: None,
                    idempotency_key_arg: None,
                    requires_tty: false,
                    args: vec![
                        ArgSpec {
                            name: "--limit".to_string(),
                            short: None,
                            arg_type: "integer".to_string(),
                            required: false,
                            default: Some(serde_json::json!(20)),
                            description: Some("Max records".to_string()),
                        },
                        ArgSpec {
                            name: "--cursor".to_string(),
                            short: None,
                            arg_type: "string".to_string(),
                            required: false,
                            default: None,
                            description: Some("Pagination cursor".to_string()),
                        },
                        ArgSpec {
                            name: "--fields".to_string(),
                            short: None,
                            arg_type: "string[]".to_string(),
                            required: false,
                            default: None,
                            description: Some("Fields to include".to_string()),
                        },
                    ],
                    output_fields: vec![OutputField {
                        name: "id".to_string(),
                        field_type: FieldType::String,
                        nullable: false,
                        enum_values: vec![],
                        items: None,
                        fields: None,
                    }],
                    stdout_schema: None,
                    errors: vec!["auth".to_string(), "rate_limit".to_string()],
                },
            ],
            errors: CliSpecDocument::standard_errors(),
            outcomes: vec![OutcomeSpec {
                code: 1,
                name: "diff_found".to_string(),
                description: "Differences detected".to_string(),
            }],
        }
    }

    #[test]
    fn valid_doc_scores_100() {
        let report = validate_clispec(&minimal_valid_doc());
        assert!(report.valid, "findings: {:?}", report.findings);
        assert_eq!(report.score, 100);
    }

    #[test]
    fn catches_dangling_arg_and_unbounded_without_pagination() {
        let mut doc = minimal_valid_doc();
        doc.commands[1].pagination = None;
        doc.commands[1].fields_arg = Some("--nonexistent".to_string());
        let report = validate_clispec(&doc);
        assert!(!report.valid);
        assert!(report.findings.iter().any(|f| f.code == "SPEC015"));
        assert!(report.findings.iter().any(|f| f.code == "SPEC017"));
    }

    #[test]
    fn subtree_filter_retains_metadata() {
        let doc = minimal_valid_doc();
        let filtered = doc.filter_subtree("items");
        assert_eq!(filtered.commands.len(), 1);
        assert_eq!(filtered.commands[0].name, "items list");
        assert_eq!(filtered.errors.len(), doc.errors.len());
    }

    #[test]
    fn rejects_unsafe_ieee754_integer_defaults() {
        let mut doc = minimal_valid_doc();
        // Boundary safe integers pass
        doc.commands[1].args.push(ArgSpec {
            name: "--max-safe".to_string(),
            short: None,
            arg_type: "integer".to_string(),
            required: false,
            default: Some(serde_json::json!(IEEE754_SAFE_INT_MAX)),
            description: Some("Max safe int".to_string()),
        });
        doc.commands[1].args.push(ArgSpec {
            name: "--min-safe".to_string(),
            short: None,
            arg_type: "integer".to_string(),
            required: false,
            default: Some(serde_json::json!(IEEE754_SAFE_INT_MIN)),
            description: Some("Min safe int".to_string()),
        });
        assert!(validate_clispec(&doc).valid);

        // Above 2^53 is rejected
        doc.commands[1].args.push(ArgSpec {
            name: "--unsafe-hi".to_string(),
            short: None,
            arg_type: "integer".to_string(),
            required: false,
            default: Some(serde_json::json!(IEEE754_SAFE_INT_MAX + 1)),
            description: Some("Unsafe high int".to_string()),
        });
        // Below -(2^53) is rejected
        doc.commands[1].args.push(ArgSpec {
            name: "--unsafe-lo".to_string(),
            short: None,
            arg_type: "integer".to_string(),
            required: false,
            default: Some(serde_json::json!(IEEE754_SAFE_INT_MIN - 1)),
            description: Some("Unsafe low int".to_string()),
        });
        let report = validate_clispec(&doc);
        assert!(!report.valid);
        assert_eq!(
            report.findings.iter().filter(|f| f.code == "SPEC040").count(),
            2,
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn rejects_non_finite_float_defaults() {
        let mut doc = minimal_valid_doc();
        for (name, val) in [
            ("--nan", "NaN"),
            ("--pos-inf", "Infinity"),
            ("--neg-inf", "-Inf"),
        ] {
            doc.commands[1].args.push(ArgSpec {
                name: name.to_string(),
                short: None,
                arg_type: "number".to_string(),
                required: false,
                default: Some(serde_json::Value::String(val.to_string())),
                description: Some("Bad float".to_string()),
            });
        }
        let report = validate_clispec(&doc);
        assert!(!report.valid);
        assert_eq!(
            report.findings.iter().filter(|f| f.code == "SPEC039").count(),
            3,
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn validates_duration_defaults() {
        let mut doc = minimal_valid_doc();
        for (idx, valid_dur) in ["500ms", "30s", "5m", "2h", "7d", "0s"].iter().enumerate() {
            doc.commands[1].args.push(ArgSpec {
                name: format!("--ok-dur-{idx}"),
                short: None,
                arg_type: "duration".to_string(),
                required: false,
                default: Some(serde_json::json!(valid_dur)),
                description: Some("Valid duration".to_string()),
            });
        }
        assert!(validate_clispec(&doc).valid);

        for (idx, bad_dur) in [
            serde_json::json!("-5s"),
            serde_json::json!("10w"),
            serde_json::json!("30"),
            serde_json::json!("1.5s"),
            serde_json::json!("ms"),
            serde_json::json!(30),
        ]
        .into_iter()
        .enumerate()
        {
            doc.commands[1].args.push(ArgSpec {
                name: format!("--bad-dur-{idx}"),
                short: None,
                arg_type: "duration".to_string(),
                required: false,
                default: Some(bad_dur),
                description: Some("Invalid duration".to_string()),
            });
        }
        let report = validate_clispec(&doc);
        assert!(!report.valid);
        assert_eq!(
            report.findings.iter().filter(|f| f.code == "SPEC041").count(),
            6,
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn validates_nested_array_item_fields() {
        let mut doc = minimal_valid_doc();
        doc.commands[1].output_fields.push(OutputField {
            name: "rows".to_string(),
            field_type: FieldType::Array,
            nullable: false,
            enum_values: vec![],
            items: Some(Box::new(FieldItems {
                field_type: FieldType::Object,
                fields: Some(vec![OutputField {
                    name: "bad_nested_array".to_string(),
                    field_type: FieldType::Array,
                    nullable: false,
                    enum_values: vec![],
                    items: None,
                    fields: None,
                }]),
            })),
            fields: None,
        });
        let report = validate_clispec(&doc);
        assert!(!report.valid);
        assert!(
            report.findings.iter().any(|f| f.code == "SPEC036"),
            "expected SPEC036 for nested array without items: {:?}",
            report.findings
        );
    }
}
