#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 1: Wire-level protocol capture ingestion (HAR 1.2, PCAP/PCAPNG, live capture proxy,
//! cassettes), SSE & WebSocket codecs, pure-Rust Protobuf/gRPC & FileDescriptorSet inspection,
//! HMAC-SHA256 & AWS SigV4 request signing, pre-disk secret redaction, normalizers,
//! byte/semantic wire diffing, local HTTP/SSE replay server, read-only shadow comparison,
//! drift classification, and mutation `selftest`.

pub mod cassette;
pub mod diff;
pub mod drift;
pub mod har;
pub mod pcap;
pub mod proto;
pub mod proxy;
pub mod redact;
pub mod replay;
pub mod selftest;
pub mod shadow;
pub mod signing;
pub mod stream;

pub use cassette::{CassetteCaseMeta, CassetteLockfile, load_cassette_jsonl, save_cassette_jsonl};
pub use diff::{
    NormalizerConfig, WireDiffCategory, WireDiffFinding, WireDiffReport,
    detect_double_run_wildcards, diff_exchanges,
};
pub use drift::{DriftEntry, DriftKind, DriftReport, classify_drift, render_drift_markdown};
pub use har::{HarImportOptions, parse_har_1_2};
pub use pcap::{build_synthetic_pcap_for_http, parse_pcap_bytes};
pub use proto::{
    ProtoDescriptorSummary, ProtoField, ProtoValue, decode_grpc_frame, decode_protobuf_wire,
    encode_grpc_frame, encode_protobuf_wire, inspect_file_descriptor_set,
};
pub use proxy::{CaptureProxy, CaptureProxyHandle};
pub use redact::{Redactor, scan_for_unredacted_secrets};
pub use replay::{ChaosFault, ReplayServer, ReplayServerHandle};
pub use selftest::{MutationCheck, SelftestReport, run_wire_selftest};
pub use shadow::{ShadowMismatch, ShadowReport, run_shadow_compare};
pub use signing::{hmac_sha256, sign_aws_sigv4_headers, sign_hmac_sha256_hex};
pub use stream::{decode_ws_frame, encode_ws_text_frame, parse_sse_frames, render_sse_frames};
