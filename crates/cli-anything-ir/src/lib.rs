#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 0: Canonical Intermediate Representations for wire exchanges, discovered target
//! surfaces, `clispec` v0.3 schemas (with 3-layer conformance validation), and companion
//! CLI description formats (`usage.kdl`, `opencli.json`).
//!
//! Pure data and validation — zero I/O, WASM-safe.

pub mod clispec;
pub mod export;
pub mod target;
pub mod wire;

pub use clispec::{
    ArgSpec, Cardinality, CliSpecDocument, CommandSpec, ConformanceFinding, ConformanceReport,
    Effects, ErrorSpec, FieldType, GlobalArg, OutcomeSpec, OutputDefaults, OutputField, OutputKind,
    PaginationSpec, PaginationStyle, Severity, validate_clispec,
};
pub use export::{
    EnrichedSpecStrings, compile_target_to_clispec, remap_reserved_cli_flag,
    render_clispec_json_pretty, render_enriched_specs_from_target, render_opencli_json,
    render_opencli_json_pretty, render_usage_kdl,
};
pub use target::{
    AuthFlow, EndpointSpec, ParamLocation, ParamSpec, PolicyMode, TargetKind, TargetSpec,
};
pub use wire::{
    ContentEncoding, MultipartPart, OrderedHeader, RedactionRecord, StreamFrame, TransportProtocol,
    WireBody, WireExchange, WireRequest, WireResponse,
};
