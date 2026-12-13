use cli_anything_evidence::EvidenceId;
use serde::{Deserialize, Serialize};

/// Transport/framing protocol observed on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol {
    #[default]
    Http11,
    Http2,
    Http3,
    WebSocket,
    Sse,
    Grpc,
    GrpcWeb,
    LocalIpc(String),
}

/// Wire content encoding applied to a request or response body.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentEncoding {
    #[default]
    Identity,
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

/// Preserves exact wire header name casing, ordering, and duplicates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderedHeader {
    pub name: String,
    pub value: String,
}

impl OrderedHeader {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Single part inside a `multipart/form-data` payload preserving exact wire order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartPart {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub body_utf8_or_b64: String,
    #[serde(default)]
    pub is_base64: bool,
}

/// Wire body preserving exact encoding & serialization semantics.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireBody {
    #[default]
    Empty,
    Json {
        value: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        raw: Option<String>,
    },
    FormUrlEncoded {
        fields: Vec<(String, String)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        raw: Option<String>,
    },
    Multipart {
        boundary: String,
        parts: Vec<MultipartPart>,
    },
    Protobuf {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message_type: Option<String>,
        raw_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decoded: Option<serde_json::Value>,
    },
    Text {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
        text: String,
    },
    Binary {
        media_type: String,
        raw_b64: String,
    },
}

/// Frame emitted on a streaming transport (SSE, WebSocket, gRPC stream).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamFrame {
    pub direction: String,
    pub frame_type: String,
    pub payload: String,
    #[serde(default)]
    pub offset_ms: u64,
}

/// Audit note recording what sensitive material was scrubbed before writing a cassette to disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionRecord {
    pub location: String,
    pub category: String,
    pub placeholder: String,
}

/// Canonical wire-level request representation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireRequest {
    pub method: String,
    /// Full URL or origin + raw request target preserving exact query encoding & ordering.
    pub url: String,
    #[serde(default)]
    pub protocol: TransportProtocol,
    #[serde(default)]
    pub headers: Vec<OrderedHeader>,
    #[serde(default)]
    pub content_encoding: ContentEncoding,
    #[serde(default)]
    pub body: WireBody,
}

/// Canonical wire-level response representation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireResponse {
    pub status: u16,
    #[serde(default)]
    pub protocol: TransportProtocol,
    #[serde(default)]
    pub headers: Vec<OrderedHeader>,
    #[serde(default)]
    pub content_encoding: ContentEncoding,
    #[serde(default)]
    pub body: WireBody,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stream_frames: Vec<StreamFrame>,
}

/// Complete captured request/response exchange linked to its evidence provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireExchange {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<EvidenceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at: Option<String>,
    pub request: WireRequest,
    pub response: WireResponse,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redactions: Vec<RedactionRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volatile_pointers: Vec<String>,
}

impl WireRequest {
    /// Returns the first header value matching `name` case-insensitively.
    pub fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
}

impl WireResponse {
    /// Returns the first header value matching `name` case-insensitively.
    pub fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
}
