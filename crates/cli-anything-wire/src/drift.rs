use crate::diff::{NormalizerConfig, WireDiffReport, diff_exchanges};
use cli_anything_ir::WireExchange;
use serde::{Deserialize, Serialize};

/// Classification of upstream vs generated-CLI drift (adopted from `rust-anything app drift`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    Matched,
    CliRegressed,
    UpstreamChanged,
    BothDiverged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftEntry {
    pub case_name: String,
    pub kind: DriftKind,
    pub details: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftReport {
    pub has_drift: bool,
    pub entries: Vec<DriftEntry>,
}

/// Classifies drift by comparing baseline cassette against both live/canary upstream
/// exchanges and the generated CLI's replayed exchanges.
pub fn classify_drift(
    case_name: &str,
    baseline: &[WireExchange],
    live_upstream: Option<&[WireExchange]>,
    cli_actual: &[WireExchange],
    cfg: &NormalizerConfig,
) -> DriftReport {
    let cli_diff: WireDiffReport = diff_exchanges(baseline, cli_actual, cfg);
    let upstream_diff: Option<WireDiffReport> =
        live_upstream.map(|live| diff_exchanges(baseline, live, cfg));

    let upstream_changed = upstream_diff.as_ref().is_some_and(|d| !d.matched);
    let cli_changed = !cli_diff.matched;

    let (kind, details) = match (upstream_changed, cli_changed) {
        (false, false) => (DriftKind::Matched, "100% wire match".to_string()),
        (false, true) => (
            DriftKind::CliRegressed,
            format!("{} wire differences against baseline cassette", cli_diff.findings.len()),
        ),
        (true, false) => (
            DriftKind::UpstreamChanged,
            format!(
                "upstream diverged ({} findings); generated CLI still matches old baseline",
                upstream_diff.map_or(0, |d| d.findings.len())
            ),
        ),
        (true, true) => (
            DriftKind::BothDiverged,
            "both live upstream and generated CLI diverged from baseline".to_string(),
        ),
    };

    DriftReport {
        has_drift: kind != DriftKind::Matched,
        entries: vec![DriftEntry {
            case_name: case_name.to_string(),
            kind,
            details,
        }],
    }
}

/// Renders a stable Markdown drift report suitable for GitHub Actions artifacts & PR comments.
pub fn render_drift_markdown(report: &DriftReport) -> String {
    let mut out = String::from("# Wire Drift Report\n\n| Case | Status | Details |\n| :--- | :--- | :--- |\n");
    for entry in &report.entries {
        out.push_str(&format!(
            "| `{}` | `{:?}` | {} |\n",
            entry.case_name, entry.kind, entry.details
        ));
    }
    out
}
