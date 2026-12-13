#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 1: Wire-level protocol capture ingestion (HAR 1.2, PCAP/PCAPNG, CDP NDJSON, live
//! capture proxy, cassettes), SSE & WebSocket codecs, MessagePack/CBOR binary codecs,
//! HTTP/2 framing/SETTINGS/pseudo-header order validation, pure-Rust Protobuf/gRPC &
//! FileDescriptorSet inspection, HMAC-SHA256 & AWS SigV4 request signing, pre-disk secret
//! redaction, normalizers, byte/semantic wire diffing, local HTTP/SSE replay server with
//! stateful chaos fault injection, read-only shadow comparison, drift classification, and
//! mutation `selftest`.

pub mod binary_codecs;
pub mod cassette;
pub mod cdp_live;
pub mod cdp_protocol;
pub mod dev_ca;
pub mod diff;
pub mod drift;
pub mod har;
pub mod http2;
pub mod http3;
pub mod pcap;
pub mod proto;
pub mod proxy;
pub mod redact;
pub mod replay;
pub mod selftest;
pub mod shadow;
pub mod signing;
pub mod stream;
pub mod symbolic;

pub use binary_codecs::{decode_cbor, decode_msgpack, encode_cbor, encode_msgpack};
pub use cassette::{CassetteCaseMeta, CassetteLockfile, load_cassette_jsonl, save_cassette_jsonl};
pub use cdp_live::{CdpTarget, capture_cdp_websocket, discover_cdp_targets};
pub use cdp_protocol::parse_cdp_events;
pub use dev_ca::{DevCaBundle, LeafCertBundle, generate_dev_ca, sign_leaf_cert};
pub use diff::{
    NormalizerConfig, WireDiffCategory, WireDiffFinding, WireDiffReport,
    detect_double_run_wildcards, diff_exchanges,
};
pub use drift::{DriftEntry, DriftKind, DriftReport, classify_drift, render_drift_markdown};
pub use har::{HarImportOptions, parse_har_1_2};
pub use http2::{
    HTTP2_FRAME_SETTINGS, Http2Frame, Http2Settings, decode_http2_frame, decode_settings_frame,
    encode_http2_frame, encode_settings_frame, validate_pseudo_header_order,
};
pub use http3::{
    HTTP3_FRAME_DATA, HTTP3_FRAME_HEADERS, HTTP3_FRAME_SETTINGS, Http3Frame, Http3Settings,
    QUIC_VARINT_MAX, decode_http3_frame, decode_http3_settings, decode_qpack_headers,
    decode_quic_varint, encode_http3_frame, encode_http3_settings, encode_qpack_headers,
    encode_quic_varint,
};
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
pub use symbolic::{
    NumericFamily, NumericFormula, RecoveredRule, RecoveredRuleKind, ResolutionTier,
    StringTransform, StringTransformKind, infer_numeric_formula, infer_string_transform,
    recover_exchange_rules,
};
