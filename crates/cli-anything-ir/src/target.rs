use crate::clispec::{Cardinality, Effects, OutputField, OutputKind, PaginationSpec};
use cli_anything_evidence::{EvidenceId, ResidualUnknown};
use serde::{Deserialize, Serialize};

/// Category of source target analyzed by `cli-anything`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Web,
    Android,
    Ios,
    Desktop,
    Spec,
}

/// Engine authorization policy mode (adopted from `storytold/craft-anything`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyMode {
    /// Permits formal specs, user-supplied HAR exports, and public API observation only.
    #[default]
    CleanRoom,
    /// Explicit opt-in for user-owned or authorized debug bundles, APKs, IPAs, ASARs, and local dev proxies.
    AuthorizedDeep,
}

/// Declarative authentication lifecycle model synthesized from target inspection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthFlow {
    #[default]
    None,
    ApiKey {
        placement: ParamLocation,
        name: String,
        env_var: String,
    },
    BearerToken {
        env_var: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refresh_url: Option<String>,
    },
    BasicAuth {
        env_var: String,
    },
    OAuth2Pkce {
        authorize_url: String,
        token_url: String,
        #[serde(default)]
        scopes: Vec<String>,
    },
    OAuth2DeviceCode {
        device_code_url: String,
        token_url: String,
        #[serde(default)]
        scopes: Vec<String>,
    },
    BrowserSession {
        login_url: String,
        #[serde(default)]
        cookie_names: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        csrf_header: Option<String>,
    },
    MutualTls {
        cert_env_var: String,
        key_env_var: String,
    },
    HmacSigning {
        algorithm: String,
        signed_headers: Vec<String>,
    },
}

/// Where a parameter appears on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamLocation {
    Path,
    Query,
    Header,
    Cookie,
    Body,
}

/// Parameter specification for an endpoint/command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamSpec {
    pub name: String,
    pub cli_flag: String,
    pub location: ParamLocation,
    pub param_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Discovered API/IPC endpoint mapped into a CLI command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointSpec {
    /// Flat space-separated CLI command path, e.g. `"todos list"`.
    pub command_path: String,
    pub description: String,
    pub method: String,
    /// Parameterized path template, e.g. `"/v1/todos/{todo_id}"`.
    pub path_template: String,
    pub effects: Effects,
    pub output_kind: OutputKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cardinality: Option<Cardinality>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationSpec>,
    #[serde(default)]
    pub destructive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_header: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<ParamSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_fields: Vec<OutputField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<EvidenceId>,
}

/// Canonical Target Surface IR from which CLI code, specs, and skills compile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetSpec {
    pub schema_version: u32,
    pub cli_name: String,
    pub version: String,
    pub description: String,
    pub kind: TargetKind,
    pub policy: PolicyMode,
    pub base_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_origins: Vec<String>,
    #[serde(default)]
    pub auth: AuthFlow,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_alternatives: Vec<AuthFlow>,
    #[serde(default)]
    pub endpoints: Vec<EndpointSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknowns: Vec<ResidualUnknown>,
}
