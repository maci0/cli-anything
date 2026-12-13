use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::OrderedHeader;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// RFC 9113 HTTP/2 SETTINGS frame type (`0x04`).
pub const HTTP2_FRAME_SETTINGS: u8 = 0x04;

/// A single RFC 9113 HTTP/2 binary frame with its 9-byte header fields and payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http2Frame {
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

/// Ordered HTTP/2 SETTINGS parameter list preserving exact wire order and values
/// for client/server fingerprinting and wire diffing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http2Settings {
    pub entries: Vec<(u16, u32)>,
}

/// Encodes an [`Http2Frame`] into RFC 9113 Section 4.1 wire format (9-byte header + payload).
///
/// The reserved high bit of `stream_id` is cleared (`stream_id & 0x7fff_ffff`).
pub fn encode_http2_frame(frame: &Http2Frame) -> Vec<u8> {
    let len = frame.payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame.frame_type);
    out.push(frame.flags);
    let sid = frame.stream_id & 0x7fff_ffff;
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&frame.payload);
    out
}

/// Decodes a single RFC 9113 HTTP/2 frame from the start of `bytes`.
///
/// Returns `(frame, bytes_consumed)`.
pub fn decode_http2_frame(bytes: &[u8]) -> Result<(Http2Frame, usize), ToolError> {
    if bytes.len() < 9 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "truncated HTTP/2 frame header: need 9 bytes, got {}",
                bytes.len()
            ),
        ));
    }
    let length = ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize);
    let frame_type = bytes[3];
    let flags = bytes[4];
    let stream_id = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & 0x7fff_ffff;

    let total = 9 + length;
    if bytes.len() < total {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "truncated HTTP/2 frame payload: declared {length} bytes, have {}",
                bytes.len() - 9
            ),
        ));
    }

    Ok((
        Http2Frame {
            frame_type,
            flags,
            stream_id,
            payload: bytes[9..total].to_vec(),
        },
        total,
    ))
}

/// Encodes [`Http2Settings`] into a complete RFC 9113 SETTINGS frame (`type = 0x04`, `stream_id = 0`)
/// preserving the exact parameter order and values.
pub fn encode_settings_frame(settings: &Http2Settings) -> Vec<u8> {
    let mut payload = Vec::with_capacity(settings.entries.len() * 6);
    for &(id, value) in &settings.entries {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    encode_http2_frame(&Http2Frame {
        frame_type: HTTP2_FRAME_SETTINGS,
        flags: 0,
        stream_id: 0,
        payload,
    })
}

/// Decodes an HTTP/2 SETTINGS frame payload (each setting is a 6-byte `(u16, u32)` pair)
/// preserving exact wire order.
pub fn decode_settings_frame(payload: &[u8]) -> Result<Http2Settings, ToolError> {
    if !payload.len().is_multiple_of(6) {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "invalid HTTP/2 SETTINGS payload length {}: must be a multiple of 6",
                payload.len()
            ),
        ));
    }
    let mut entries = Vec::with_capacity(payload.len() / 6);
    for chunk in payload.as_chunks::<6>().0 {
        let id = u16::from_be_bytes([chunk[0], chunk[1]]);
        let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
        entries.push((id, val));
    }
    Ok(Http2Settings { entries })
}

const VALID_PSEUDO_HEADERS: &[&str] = &[
    ":method",
    ":scheme",
    ":authority",
    ":path",
    ":status",
    ":protocol",
];

/// Validates RFC 9113 Section 8.3 pseudo-header ordering on an ordered header list.
///
/// Ensures:
/// - All pseudo-headers (`:method`, `:scheme`, `:authority`, `:path`, `:status`, `:protocol`)
///   appear strictly before any regular header fields.
/// - No unknown or duplicate pseudo-headers are present.
///
/// Returns the exact wire order of pseudo-header names for fingerprinting and diffing.
pub fn validate_pseudo_header_order(headers: &[OrderedHeader]) -> Result<Vec<String>, ToolError> {
    let mut seen_regular = false;
    let mut seen_pseudo = HashSet::new();
    let mut order = Vec::new();

    for h in headers {
        if h.name.starts_with(':') {
            if seen_regular {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!(
                        "RFC 9113 violation: pseudo-header `{}` appeared after a regular header",
                        h.name
                    ),
                ));
            }
            if !VALID_PSEUDO_HEADERS.contains(&h.name.as_str()) {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!("unknown or invalid HTTP/2 pseudo-header `{}`", h.name),
                ));
            }
            if !seen_pseudo.insert(h.name.as_str()) {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!("duplicate HTTP/2 pseudo-header `{}`", h.name),
                ));
            }
            order.push(h.name.clone());
        } else {
            seen_regular = true;
        }
    }

    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http2_frame_roundtrip_and_reserved_bit_masking() {
        let frame = Http2Frame {
            frame_type: 0x01,
            flags: 0x05,
            stream_id: 0x8000_0007, // high reserved bit set
            payload: b"hello-h2".to_vec(),
        };
        let wire = encode_http2_frame(&frame);
        assert_eq!(wire.len(), 9 + 8);
        let (decoded, consumed) = decode_http2_frame(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded.frame_type, 0x01);
        assert_eq!(decoded.flags, 0x05);
        assert_eq!(decoded.stream_id, 7);
        assert_eq!(decoded.payload, b"hello-h2");
    }

    #[test]
    fn http2_settings_preserves_exact_order_and_values() {
        let settings = Http2Settings {
            entries: vec![
                (0x01, 65536),  // HEADER_TABLE_SIZE
                (0x02, 0),      // ENABLE_PUSH
                (0x04, 6291456), // INITIAL_WINDOW_SIZE
                (0x06, 262144), // MAX_HEADER_LIST_SIZE
            ],
        };
        let wire = encode_settings_frame(&settings);
        let (frame, consumed) = decode_http2_frame(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(frame.frame_type, HTTP2_FRAME_SETTINGS);
        assert_eq!(frame.stream_id, 0);
        let decoded = decode_settings_frame(&frame.payload).unwrap();
        assert_eq!(decoded, settings);
    }

    #[test]
    fn http2_settings_rejects_bad_length() {
        assert!(decode_settings_frame(&[0, 1, 0, 0, 1]).is_err());
    }

    #[test]
    fn pseudo_header_order_validates_and_fingerprints() {
        let headers = vec![
            OrderedHeader::new(":method", "GET"),
            OrderedHeader::new(":authority", "api.example.com"),
            OrderedHeader::new(":scheme", "https"),
            OrderedHeader::new(":path", "/v1/items"),
            OrderedHeader::new("accept", "application/json"),
            OrderedHeader::new("user-agent", "cli-anything/1.0"),
        ];
        let order = validate_pseudo_header_order(&headers).unwrap();
        assert_eq!(order, vec![":method", ":authority", ":scheme", ":path"]);
    }

    #[test]
    fn pseudo_header_after_regular_header_is_rejected() {
        let headers = vec![
            OrderedHeader::new(":method", "GET"),
            OrderedHeader::new("accept", "*/*"),
            OrderedHeader::new(":path", "/v1/items"),
        ];
        assert!(validate_pseudo_header_order(&headers).is_err());
    }

    #[test]
    fn duplicate_or_unknown_pseudo_header_is_rejected() {
        let dup = vec![
            OrderedHeader::new(":method", "GET"),
            OrderedHeader::new(":method", "POST"),
        ];
        assert!(validate_pseudo_header_order(&dup).is_err());

        let unknown = vec![OrderedHeader::new(":custom", "val")];
        assert!(validate_pseudo_header_order(&unknown).is_err());
    }
}
