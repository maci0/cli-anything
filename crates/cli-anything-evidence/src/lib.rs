#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 0: Content-addressed evidence ledger, residual unknowns, agent result-budget paging,
//! and the canonical `clispec` v0.3 `ErrorKind` / `ToolError` contract.
//!
//! Pure data and deterministic logic — zero filesystem or network I/O, WASM-safe.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

/// Content-addressed identifier for an [`EvidenceRecord`] (`ev_<16 hex chars>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EvidenceId(String);

impl EvidenceId {
    /// Derives a deterministic evidence ID from canonical input material.
    pub fn from_material(kind: &str, locator: &str, payload: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(kind.as_bytes());
        hasher.update(b"\0");
        hasher.update(locator.as_bytes());
        hasher.update(b"\0");
        hasher.update(payload);
        let digest = hasher.finalize();
        let hex = encode_hex(&digest[..8]);
        Self(format!("ev_{hex}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EvidenceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Confidence level assigned to an evidence-backed claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Confirmed against live/replayed wire execution or formal machine schema.
    Verified,
    /// Directly observed in captured traffic or typed static artifacts.
    High,
    /// Synthesized from partial captures or heuristic static inspection.
    Medium,
    /// Best-effort inference requiring verification or user confirmation.
    Inferred,
}

/// Origin category of an evidence record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    HarCapture,
    LocalProxy,
    OpenApi,
    GraphQlSdl,
    ProtoDescriptor,
    JsBundleAst,
    ApkManifest,
    IpaPlist,
    DesktopIpc,
    ManualRule,
    GateVerifier,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HarCapture => "har_capture",
            Self::LocalProxy => "local_proxy",
            Self::OpenApi => "openapi",
            Self::GraphQlSdl => "graphql_sdl",
            Self::ProtoDescriptor => "proto_descriptor",
            Self::JsBundleAst => "js_bundle_ast",
            Self::ApkManifest => "apk_manifest",
            Self::IpaPlist => "ipa_plist",
            Self::DesktopIpc => "desktop_ipc",
            Self::ManualRule => "manual_rule",
            Self::GateVerifier => "gate_verifier",
        }
    }
}

/// Coverage telemetry for an evidence record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageSummary {
    pub observed_requests: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub distinct_status_codes: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Explicit residual unknown tracked until resolved or waived by a human operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualUnknown {
    pub id: String,
    pub kind: String,
    pub question: String,
    pub suggested_action: String,
    #[serde(default)]
    pub resolved: bool,
}

/// Immutable, content-addressed evidence entry backing discovered API facts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub id: EvidenceId,
    pub source_kind: SourceKind,
    pub locator: String,
    pub summary: String,
    pub confidence: Confidence,
    #[serde(default)]
    pub coverage: CoverageSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknowns: Vec<ResidualUnknown>,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub data: serde_json::Value,
}

impl EvidenceRecord {
    /// Creates a new content-addressed evidence record.
    pub fn new(
        source_kind: SourceKind,
        locator: impl Into<String>,
        summary: impl Into<String>,
        confidence: Confidence,
        data: serde_json::Value,
    ) -> Self {
        let locator = locator.into();
        let summary = summary.into();
        let bytes = serde_json::to_vec(&data).unwrap_or_default();
        let id = EvidenceId::from_material(source_kind.as_str(), &locator, &bytes);
        Self {
            id,
            source_kind,
            locator,
            summary,
            confidence,
            coverage: CoverageSummary::default(),
            limitations: Vec::new(),
            unknowns: Vec::new(),
            data,
        }
    }
}

/// In-memory evidence ledger supporting deterministic JSONL serialization and lookup.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvidenceLedger {
    records: BTreeMap<EvidenceId, EvidenceRecord>,
}

impl EvidenceLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, record: EvidenceRecord) -> EvidenceId {
        let id = record.id.clone();
        self.records.insert(id.clone(), record);
        id
    }

    pub fn get(&self, id: &EvidenceId) -> Option<&EvidenceRecord> {
        self.records.get(id)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &EvidenceRecord> {
        self.records.values()
    }

    pub fn unresolved_unknowns(&self) -> Vec<&ResidualUnknown> {
        self.records
            .values()
            .flat_map(|r| r.unknowns.iter())
            .filter(|u| !u.resolved)
            .collect()
    }

    /// Encodes the ledger as deterministic newline-delimited JSON.
    pub fn to_jsonl(&self) -> Result<String, ToolError> {
        let mut out = String::new();
        for record in self.records.values() {
            let line = serde_json::to_string(record).map_err(|e| {
                ToolError::new(ErrorKind::Internal, format!("failed to serialize evidence: {e}"))
            })?;
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }

    /// Decodes a ledger from newline-delimited JSON.
    pub fn from_jsonl(input: &str) -> Result<Self, ToolError> {
        let mut ledger = Self::new();
        for (idx, line) in input.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let record: EvidenceRecord = serde_json::from_str(trimmed).map_err(|e| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("invalid evidence JSONL at line {}: {e}", idx + 1),
                )
            })?;
            ledger.insert(record);
        }
        Ok(ledger)
    }
}

/// Controls inline vs summarized delivery for agent result budgets (adopted from `morluto/rea`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryDetail {
    Auto,
    Summary,
    Complete,
}

/// Default byte budget (`32 KiB`) before results auto-summarize with a retained evidence pointer.
pub const DEFAULT_RESULT_BUDGET_BYTES: usize = 32 * 1024;

/// Result envelope respecting an agent's context budget.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "delivery", rename_all = "snake_case")]
pub enum BudgetedResult {
    Complete {
        evidence_id: EvidenceId,
        payload: serde_json::Value,
    },
    Summarized {
        evidence_id: EvidenceId,
        total_bytes: usize,
        row_count: Option<usize>,
        summary: String,
        hint: String,
    },
}

struct CountingWriter {
    bytes: usize,
}

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialized_json_len(value: &serde_json::Value) -> usize {
    let mut writer = CountingWriter { bytes: 0 };
    if serde_json::to_writer(&mut writer, value).is_ok() {
        writer.bytes
    } else {
        0
    }
}

/// Applies the agent result budget to a JSON value, retaining full data in the ledger if oversized.
pub fn apply_result_budget(
    record: &EvidenceRecord,
    detail: DeliveryDetail,
    max_bytes: usize,
) -> BudgetedResult {
    if matches!(detail, DeliveryDetail::Complete) {
        return BudgetedResult::Complete {
            evidence_id: record.id.clone(),
            payload: record.data.clone(),
        };
    }

    let serialized_len = serialized_json_len(&record.data);
    if matches!(detail, DeliveryDetail::Auto) && serialized_len <= max_bytes {
        return BudgetedResult::Complete {
            evidence_id: record.id.clone(),
            payload: record.data.clone(),
        };
    }

    let row_count = match &record.data {
        serde_json::Value::Array(arr) => Some(arr.len()),
        serde_json::Value::Object(map) => map
            .get("items")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len)
            .or_else(|| Some(map.len())),
        _ => None,
    };

    let hint = if serialized_len > max_bytes {
        format!(
            "Result ({serialized_len} bytes) exceeded budget ({max_bytes} bytes). Inspect retained evidence '{}' with --detail complete or narrow with --fields/--limit.",
            record.id
        )
    } else {
        format!(
            "Summary requested (--detail summary; {serialized_len} bytes). Inspect retained evidence '{}' with --detail complete or narrow with --fields/--limit.",
            record.id
        )
    };

    BudgetedResult::Summarized {
        evidence_id: record.id.clone(),
        total_bytes: serialized_len,
        row_count,
        summary: record.summary.clone(),
        hint,
    }
}

/// Canonical `clispec` v0.3 error kinds with deterministic exit-code mapping.
///
/// This single enum drives both runtime process exit codes and the `schema.errors` table
/// so documentation and runtime behavior can never drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Internal,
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
}

impl ErrorKind {
    pub const ALL: &'static [Self] = &[
        Self::Internal,
        Self::Usage,
        Self::Auth,
        Self::NotFound,
        Self::Conflict,
        Self::ConfirmationRequired,
        Self::TtyRequired,
        Self::RateLimit,
        Self::Network,
        Self::PolicyDenied,
        Self::BotChallengeRequired,
        Self::AttestationUnsupported,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Internal => "internal",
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
        }
    }

    /// Distinct exit codes in `2..=13` (code `1` is reserved for declared diff/drift outcomes).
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

    pub fn description(self) -> &'static str {
        match self {
            Self::Internal => "Unexpected internal failure or unrecoverable upstream error",
            Self::Usage => "Invalid arguments, malformed input, or validation failure",
            Self::Auth => "Authentication missing, expired, or rejected",
            Self::NotFound => "Requested resource, file, or workspace was not found",
            Self::Conflict => "Resource already exists with conflicting state",
            Self::ConfirmationRequired => "Destructive operation requires --yes without a TTY",
            Self::TtyRequired => "Command requires an interactive terminal (TTY)",
            Self::RateLimit => "Upstream or local rate limit exceeded; inspect Retry-After",
            Self::Network => "Network transport or timeout error",
            Self::PolicyDenied => "Operation blocked by Clean-Room, --read-only, or safety policy",
            Self::BotChallengeRequired => "Target presented a CAPTCHA/anti-bot challenge; human action or official API required",
            Self::AttestationUnsupported => "Target requires hardware attestation or DRM outside authorized scope",
        }
    }
}

/// Structured error contract shared across all layers.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{message}")]
pub struct ToolError {
    pub kind: ErrorKind,
    pub message: String,
    pub hint: Option<String>,
    pub details: Option<Box<serde_json::Value>>,
}

impl ToolError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            hint: None,
            details: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(Box::new(details));
        self
    }

    pub fn exit_code(&self) -> i32 {
        self.kind.exit_code()
    }

    /// Formats the single-line JSON error envelope required on the last line of `stderr`
    /// in `clispec` v0.3 structured modes.
    pub fn to_envelope_json(&self) -> String {
        let mut inner = serde_json::Map::new();
        inner.insert(
            "kind".to_string(),
            serde_json::Value::String(self.kind.as_str().to_string()),
        );
        inner.insert(
            "message".to_string(),
            serde_json::Value::String(self.message.clone()),
        );
        if let Some(hint) = &self.hint {
            inner.insert("hint".to_string(), serde_json::Value::String(hint.clone()));
        }
        inner.insert(
            "retryable".to_string(),
            serde_json::Value::Bool(self.kind.retryable()),
        );
        inner.insert(
            "exit_code".to_string(),
            serde_json::Value::Number(serde_json::Number::from(self.kind.exit_code())),
        );
        if let Some(details) = &self.details {
            inner.insert("details".to_string(), (**details).clone());
        }
        let mut root = serde_json::Map::new();
        root.insert("error".to_string(), serde_json::Value::Object(inner));
        serde_json::to_string(&serde_json::Value::Object(root))
            .unwrap_or_else(|_| "{\"error\":{\"kind\":\"internal\",\"message\":\"serialization error\"}}".to_string())
    }

    /// Formats a clean human-readable error message for TTY text mode.
    pub fn format_human(&self) -> String {
        match &self.hint {
            Some(hint) => format!("Error [{}]: {}\nHint: {}", self.kind.as_str(), self.message, hint),
            None => format!("Error [{}]: {}", self.kind.as_str(), self.message),
        }
    }
}

/// Lowercase hex helper avoiding extra external dependencies in L0.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes lowercase SHA-256 hex digest of bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex(&digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn evidence_id_is_deterministic() {
        let a = EvidenceRecord::new(
            SourceKind::HarCapture,
            "sample.har#0",
            "GET /todos",
            Confidence::High,
            json!({"status": 200}),
        );
        let b = EvidenceRecord::new(
            SourceKind::HarCapture,
            "sample.har#0",
            "GET /todos",
            Confidence::High,
            json!({"status": 200}),
        );
        assert_eq!(a.id, b.id);
        assert!(a.id.as_str().starts_with("ev_"));
    }

    #[test]
    fn ledger_roundtrip_jsonl() {
        let mut ledger = EvidenceLedger::new();
        let mut rec = EvidenceRecord::new(
            SourceKind::OpenApi,
            "spec.json#/paths/todos",
            "Todos endpoint",
            Confidence::Verified,
            json!({"method": "GET"}),
        );
        rec.unknowns.push(ResidualUnknown {
            id: "unk_1".to_string(),
            kind: "rate_limit".to_string(),
            question: "What is the 429 retry header?".to_string(),
            suggested_action: "Observe rate limit headers".to_string(),
            resolved: false,
        });
        let id = ledger.insert(rec);
        let jsonl = ledger.to_jsonl().unwrap();
        let decoded = EvidenceLedger::from_jsonl(&jsonl).unwrap();
        assert_eq!(decoded.len(), 1);
        assert!(decoded.get(&id).is_some());
        assert_eq!(decoded.unresolved_unknowns().len(), 1);
    }

    #[test]
    fn budget_summarizes_when_oversized() {
        let large_items: Vec<_> = (0..200).map(|i| json!({"id": i, "text": "a".repeat(50)})).collect();
        let rec = EvidenceRecord::new(
            SourceKind::HarCapture,
            "big.har#0",
            "Large list response",
            Confidence::High,
            json!({"items": large_items}),
        );
        let result = apply_result_budget(&rec, DeliveryDetail::Auto, 512);
        match result {
            BudgetedResult::Summarized { row_count, .. } => assert_eq!(row_count, Some(200)),
            BudgetedResult::Complete { .. } => panic!("expected summarized output"),
        }
    }

    #[test]
    fn error_codes_are_unique_and_envelope_is_single_line() {
        let mut seen = std::collections::BTreeSet::new();
        for &kind in ErrorKind::ALL {
            assert!(kind.exit_code() >= 2 && kind.exit_code() <= 125);
            assert!(seen.insert(kind.exit_code()), "duplicate exit code for {:?}", kind);
        }
        let err = ToolError::new(ErrorKind::ConfirmationRequired, "Delete requires confirmation")
            .with_hint("Pass --yes");
        let env = err.to_envelope_json();
        assert!(!env.contains('\n'));
        let parsed: serde_json::Value = serde_json::from_str(&env).unwrap();
        assert_eq!(parsed["error"]["kind"], "confirmation_required");
        assert_eq!(parsed["error"]["exit_code"], 6);
    }

    #[test]
    fn budget_complete_and_within_budget_summary_hint() {
        let rec = EvidenceRecord::new(
            SourceKind::HarCapture,
            "small.har#0",
            "Small response",
            Confidence::High,
            json!({"ok": true}),
        );
        match apply_result_budget(&rec, DeliveryDetail::Complete, 1) {
            BudgetedResult::Complete { payload, .. } => assert_eq!(payload, json!({"ok": true})),
            BudgetedResult::Summarized { .. } => panic!("expected complete output"),
        }
        match apply_result_budget(&rec, DeliveryDetail::Summary, 1024) {
            BudgetedResult::Summarized {
                total_bytes, hint, ..
            } => {
                assert_eq!(total_bytes, r#"{"ok":true}"#.len());
                assert!(
                    !hint.contains("exceeded budget"),
                    "within-budget summary hint should not claim exceeded budget: {hint}"
                );
            }
            BudgetedResult::Complete { .. } => panic!("expected summarized output"),
        }
    }
}
