use cli_anything_evidence::{ErrorKind, ToolError, sha256_hex};
use cli_anything_ir::WireExchange;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Metadata for a single recorded cassette in `cassettes/cases.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CassetteCaseMeta {
    pub file: String,
    pub sha256: String,
    pub exchanges: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wildcard_pointers: Vec<String>,
    pub captured_with: String,
    pub redactions: usize,
}

/// Tamper-evident cassette lockfile (`cassettes/cases.json`, modeled after `rust-anything`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CassetteLockfile {
    pub schema_version: u32,
    pub target: String,
    #[serde(default)]
    pub normalizers: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_normalizers: BTreeMap<String, String>,
    #[serde(default)]
    pub cases: BTreeMap<String, CassetteCaseMeta>,
}

impl CassetteLockfile {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            schema_version: 1,
            target: target.into(),
            normalizers: vec![
                "timestamps".to_string(),
                "uuids".to_string(),
                "volatile-headers".to_string(),
            ],
            custom_normalizers: BTreeMap::new(),
            cases: BTreeMap::new(),
        }
    }

    /// Verifies that every case listed in `cases.json` exists and matches its SHA-256 digest.
    pub fn verify_dir(&self, cassettes_dir: &Path) -> Result<(), ToolError> {
        for (name, meta) in &self.cases {
            let path = cassettes_dir.join(&meta.file);
            let bytes = fs::read(&path).map_err(|e| {
                ToolError::new(
                    ErrorKind::NotFound,
                    format!("cassette '{name}' missing at '{}': {e}", path.display()),
                )
            })?;
            let actual = sha256_hex(&bytes);
            if actual != meta.sha256 {
                return Err(ToolError::new(
                    ErrorKind::Conflict,
                    format!(
                        "cassette '{name}' digest mismatch: expected {}, got {}",
                        meta.sha256, actual
                    ),
                )
                .with_hint("Re-record or re-synthesize cassettes to refresh cases.json"));
            }
        }
        Ok(())
    }
}

/// Serializes exchanges to deterministic JSONL and returns the content + SHA-256 digest.
pub fn save_cassette_jsonl(
    path: &Path,
    exchanges: &[WireExchange],
) -> Result<(String, usize), ToolError> {
    let mut out = String::new();
    let mut redactions = 0usize;
    for ex in exchanges {
        redactions += ex.redactions.len();
        let line = serde_json::to_string(ex).map_err(|e| {
            ToolError::new(ErrorKind::Internal, format!("failed to serialize cassette: {e}"))
        })?;
        out.push_str(&line);
        out.push('\n');
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            ToolError::new(
                ErrorKind::Internal,
                format!("failed to create cassette directory '{}': {e}", parent.display()),
            )
        })?;
    }
    fs::write(path, out.as_bytes()).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to write cassette '{}': {e}", path.display()),
        )
    })?;
    Ok((sha256_hex(out.as_bytes()), redactions))
}

/// Loads a `.cassette.jsonl` file from disk.
pub fn load_cassette_jsonl(path: &Path) -> Result<Vec<WireExchange>, ToolError> {
    let text = fs::read_to_string(path).map_err(|e| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("failed to read cassette '{}': {e}", path.display()),
        )
    })?;
    parse_cassette_jsonl(&text)
}

/// Parses exchanges from JSONL text.
pub fn parse_cassette_jsonl(text: &str) -> Result<Vec<WireExchange>, ToolError> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ex: WireExchange = serde_json::from_str(trimmed).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!("invalid cassette JSONL at line {}: {e}", idx + 1),
            )
        })?;
        out.push(ex);
    }
    Ok(out)
}
