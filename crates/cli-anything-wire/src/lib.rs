#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 1: Wire-level protocol capture ingestion (HAR 1.2, cassettes), pre-disk secret
//! redaction, normalizers, byte/semantic wire diffing, local HTTP replay server, drift
//! classification, and mutation `selftest`.

pub mod cassette;
pub mod diff;
pub mod drift;
pub mod har;
pub mod redact;
pub mod replay;
pub mod selftest;

pub use cassette::{CassetteCaseMeta, CassetteLockfile, load_cassette_jsonl, save_cassette_jsonl};
pub use diff::{
    NormalizerConfig, WireDiffCategory, WireDiffFinding, WireDiffReport,
    detect_double_run_wildcards, diff_exchanges,
};
pub use drift::{DriftEntry, DriftKind, DriftReport, classify_drift, render_drift_markdown};
pub use har::{HarImportOptions, parse_har_1_2};
pub use redact::{Redactor, scan_for_unredacted_secrets};
pub use replay::{ChaosFault, ReplayServer, ReplayServerHandle};
pub use selftest::{MutationCheck, SelftestReport, run_wire_selftest};
