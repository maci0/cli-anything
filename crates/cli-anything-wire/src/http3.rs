use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::OrderedHeader;
use serde::{Deserialize, Serialize};

/// Maximum integer representable by an RFC 9000 Section 16 QUIC variable-length integer (`2^62 - 1`).
pub const QUIC_VARINT_MAX: u64 = (1u64 << 62) - 1;

/// RFC 9114 HTTP/3 DATA frame type (`0x00`).
pub const HTTP3_FRAME_DATA: u64 = 0x00;
/// RFC 9114 HTTP/3 HEADERS frame type (`0x01`).
pub const HTTP3_FRAME_HEADERS: u64 = 0x01;
/// RFC 9114 HTTP/3 SETTINGS frame type (`0x04`).
pub const HTTP3_FRAME_SETTINGS: u64 = 0x04;

/// A single RFC 9114 HTTP/3 binary frame (`Type` varint, `Length` varint, `Frame Payload`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http3Frame {
    pub frame_type: u64,
    pub payload: Vec<u8>,
}

/// Ordered HTTP/3 SETTINGS parameter list preserving exact wire order and values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http3Settings {
    pub entries: Vec<(u64, u64)>,
}

/// Encodes a `u64` into RFC 9000 Section 16 QUIC variable-length integer wire format
/// (1, 2, 4, or 8 bytes).
pub fn encode_quic_varint(value: u64) -> Result<Vec<u8>, ToolError> {
    if value < (1u64 << 6) {
        Ok(vec![value as u8])
    } else if value < (1u64 << 14) {
        let encoded = (0x4000u16) | (value as u16);
        Ok(encoded.to_be_bytes().to_vec())
    } else if value < (1u64 << 30) {
        let encoded = (0x8000_0000u32) | (value as u32);
        Ok(encoded.to_be_bytes().to_vec())
    } else if value <= QUIC_VARINT_MAX {
        let encoded = (0xc000_0000_0000_0000u64) | value;
        Ok(encoded.to_be_bytes().to_vec())
    } else {
        Err(ToolError::new(
            ErrorKind::Usage,
            format!("QUIC varint overflow: {value} exceeds max {QUIC_VARINT_MAX}"),
        ))
    }
}

/// Decodes a single RFC 9000 Section 16 QUIC variable-length integer from the start of `bytes`.
///
/// Returns `(value, bytes_consumed)`.
pub fn decode_quic_varint(bytes: &[u8]) -> Result<(u64, usize), ToolError> {
    let Some(&first) = bytes.first() else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "truncated QUIC varint: empty input",
        ));
    };

    let len = 1usize << (first >> 6);
    if bytes.len() < len {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "truncated QUIC varint: need {len} bytes, got {}",
                bytes.len()
            ),
        ));
    }

    let mut value = u64::from(first & 0x3f);
    for &b in &bytes[1..len] {
        value = (value << 8) | u64::from(b);
    }

    Ok((value, len))
}

/// Encodes an [`Http3Frame`] into RFC 9114 Section 7.1 wire format.
pub fn encode_http3_frame(frame: &Http3Frame) -> Result<Vec<u8>, ToolError> {
    let type_bytes = encode_quic_varint(frame.frame_type)?;
    let len_bytes = encode_quic_varint(frame.payload.len() as u64)?;
    let mut out = Vec::with_capacity(type_bytes.len() + len_bytes.len() + frame.payload.len());
    out.extend_from_slice(&type_bytes);
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(&frame.payload);
    Ok(out)
}

/// Decodes a single RFC 9114 HTTP/3 frame from the start of `bytes`.
///
/// Returns `(frame, bytes_consumed)`.
pub fn decode_http3_frame(bytes: &[u8]) -> Result<(Http3Frame, usize), ToolError> {
    let (frame_type, type_len) = decode_quic_varint(bytes)?;
    let (payload_len_u64, len_len) = decode_quic_varint(&bytes[type_len..])?;
    let payload_len = usize::try_from(payload_len_u64).map_err(|_| {
        ToolError::new(
            ErrorKind::Usage,
            format!("HTTP/3 frame length {payload_len_u64} overflows usize"),
        )
    })?;
    let header_len = type_len + len_len;
    let total = header_len.checked_add(payload_len).ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, "HTTP/3 frame total length overflow")
    })?;
    if bytes.len() < total {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "truncated HTTP/3 frame payload: declared {payload_len} bytes, have {}",
                bytes.len() - header_len
            ),
        ));
    }

    Ok((
        Http3Frame {
            frame_type,
            payload: bytes[header_len..total].to_vec(),
        },
        total,
    ))
}

/// Encodes [`Http3Settings`] into a complete RFC 9114 SETTINGS frame (`type = 0x04`)
/// preserving the exact parameter order and values.
pub fn encode_http3_settings(settings: &Http3Settings) -> Result<Vec<u8>, ToolError> {
    let mut payload = Vec::new();
    for &(id, value) in &settings.entries {
        payload.extend_from_slice(&encode_quic_varint(id)?);
        payload.extend_from_slice(&encode_quic_varint(value)?);
    }
    encode_http3_frame(&Http3Frame {
        frame_type: HTTP3_FRAME_SETTINGS,
        payload,
    })
}

/// Decodes an RFC 9114 HTTP/3 SETTINGS frame payload (sequence of `(id, value)` QUIC varint pairs)
/// preserving exact wire order.
pub fn decode_http3_settings(payload: &[u8]) -> Result<Http3Settings, ToolError> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() {
        let (id, id_len) = decode_quic_varint(&payload[offset..])?;
        offset += id_len;
        if offset >= payload.len() {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("truncated HTTP/3 SETTINGS entry: missing value for setting 0x{id:x}"),
            ));
        }
        let (value, val_len) = decode_quic_varint(&payload[offset..])?;
        offset += val_len;
        entries.push((id, value));
    }
    Ok(Http3Settings { entries })
}

/// RFC 9204 Appendix A QPACK static table (99 entries, indices 0..=98).
const QPACK_STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// Encodes an ordered header slice into an RFC 9204 QPACK Field Section using static-table
/// indexed lines, static-table name references, and literal name/value representations
/// (Required Insert Count = 0, Delta Base = 0), preserving exact header order.
pub fn encode_qpack_headers(headers: &[OrderedHeader]) -> Result<Vec<u8>, ToolError> {
    let mut out = Vec::new();
    // Encoded Field Section Prefix: Required Insert Count = 0, Sign = 0, Delta Base = 0.
    out.push(0x00);
    out.push(0x00);

    for header in headers {
        // Exact static table match -> Indexed Field Line (1 1 T=1 index(6+))
        if let Some(idx) = QPACK_STATIC_TABLE
            .iter()
            .position(|&(n, v)| n == header.name && v == header.value)
        {
            encode_prefix_int(&mut out, 0xc0, 6, idx as u64);
            continue;
        }

        // Name-only static table match -> Literal Field Line With Name Reference (0 1 N=0 T=1 index(4+))
        if let Some(idx) = QPACK_STATIC_TABLE
            .iter()
            .position(|&(n, _)| n == header.name)
        {
            encode_prefix_int(&mut out, 0x50, 4, idx as u64);
            encode_literal_string(&mut out, 0x00, 7, header.value.as_bytes());
            continue;
        }

        // Literal Field Line With Literal Name (0 0 1 N=0 H=0 name_len(3+))
        encode_literal_string(&mut out, 0x20, 3, header.name.as_bytes());
        encode_literal_string(&mut out, 0x00, 7, header.value.as_bytes());
    }

    Ok(out)
}

/// Decodes an RFC 9204 QPACK static-table Field Section (Required Insert Count = 0)
/// back into ordered [`OrderedHeader`] entries.
pub fn decode_qpack_headers(bytes: &[u8]) -> Result<Vec<OrderedHeader>, ToolError> {
    if bytes.len() < 2 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "truncated QPACK field section: missing 2-byte prefix",
        ));
    }

    let (ric, ric_len) = decode_prefix_int(bytes, 8)?;
    if ric != 0 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("unsupported QPACK dynamic table Required Insert Count {ric}: only static table (0) is supported"),
        ));
    }
    let (_delta_base, db_len) = decode_prefix_int(&bytes[ric_len..], 7)?;
    let mut offset = ric_len + db_len;
    let mut headers = Vec::new();

    while offset < bytes.len() {
        let first = bytes[offset];
        if (first & 0x80) != 0 {
            // Indexed Field Line: 1 T index(6+)
            let is_static = (first & 0x40) != 0;
            if !is_static {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    "unsupported QPACK dynamic-table indexed field line",
                ));
            }
            let (idx_u64, consumed) = decode_prefix_int(&bytes[offset..], 6)?;
            offset += consumed;
            let idx = usize::try_from(idx_u64).map_err(|_| {
                ToolError::new(ErrorKind::Usage, "QPACK static index overflows usize")
            })?;
            let &(name, value) = QPACK_STATIC_TABLE.get(idx).ok_or_else(|| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("QPACK static table index {idx} out of range"),
                )
            })?;
            headers.push(OrderedHeader::new(name, value));
        } else if (first & 0xc0) == 0x40 {
            // Literal Field Line With Name Reference: 0 1 N T index(4+)
            let is_static = (first & 0x10) != 0;
            if !is_static {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    "unsupported QPACK dynamic-table name reference",
                ));
            }
            let (idx_u64, consumed) = decode_prefix_int(&bytes[offset..], 4)?;
            offset += consumed;
            let idx = usize::try_from(idx_u64).map_err(|_| {
                ToolError::new(ErrorKind::Usage, "QPACK static index overflows usize")
            })?;
            let &(name, _) = QPACK_STATIC_TABLE.get(idx).ok_or_else(|| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("QPACK static table index {idx} out of range"),
                )
            })?;
            let (value, val_len) = decode_literal_string(&bytes[offset..], 7, 0x80)?;
            offset += val_len;
            headers.push(OrderedHeader::new(name, value));
        } else if (first & 0xe0) == 0x20 {
            // Literal Field Line With Literal Name: 0 0 1 N H name_len(3+)
            let (name, name_len) = decode_literal_string(&bytes[offset..], 3, 0x08)?;
            offset += name_len;
            let (value, val_len) = decode_literal_string(&bytes[offset..], 7, 0x80)?;
            offset += val_len;
            headers.push(OrderedHeader::new(name, value));
        } else {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("unsupported QPACK field line prefix byte 0x{first:02x}"),
            ));
        }
    }

    Ok(headers)
}

fn encode_prefix_int(out: &mut Vec<u8>, prefix_bits: u8, n: u8, value: u64) {
    let max_prefix = (1u64 << n) - 1;
    if value < max_prefix {
        out.push(prefix_bits | (value as u8));
    } else {
        out.push(prefix_bits | (max_prefix as u8));
        let mut rem = value - max_prefix;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

fn decode_prefix_int(bytes: &[u8], n: u8) -> Result<(u64, usize), ToolError> {
    let Some(&first) = bytes.first() else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "truncated QPACK prefix integer",
        ));
    };
    let max_prefix = (1u64 << n) - 1;
    let initial = u64::from(first) & max_prefix;
    if initial < max_prefix {
        return Ok((initial, 1));
    }

    let mut value = max_prefix;
    let mut shift = 0u32;
    let mut idx = 1usize;
    loop {
        let Some(&b) = bytes.get(idx) else {
            return Err(ToolError::new(
                ErrorKind::Usage,
                "truncated QPACK multi-byte prefix integer",
            ));
        };
        idx += 1;
        if shift >= 63 {
            return Err(ToolError::new(
                ErrorKind::Usage,
                "QPACK prefix integer overflow",
            ));
        }
        value = value
            .checked_add(u64::from(b & 0x7f) << shift)
            .ok_or_else(|| ToolError::new(ErrorKind::Usage, "QPACK prefix integer overflow"))?;
        if (b & 0x80) == 0 {
            return Ok((value, idx));
        }
        shift += 7;
    }
}

fn encode_literal_string(out: &mut Vec<u8>, prefix_bits: u8, n: u8, data: &[u8]) {
    encode_prefix_int(out, prefix_bits, n, data.len() as u64);
    out.extend_from_slice(data);
}

fn decode_literal_string(
    bytes: &[u8],
    n: u8,
    huffman_mask: u8,
) -> Result<(String, usize), ToolError> {
    let Some(&first) = bytes.first() else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "truncated QPACK string literal",
        ));
    };
    if (first & huffman_mask) != 0 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "QPACK Huffman-encoded strings are not supported in literal codec",
        ));
    }
    let (len_u64, prefix_len) = decode_prefix_int(bytes, n)?;
    let len = usize::try_from(len_u64).map_err(|_| {
        ToolError::new(ErrorKind::Usage, "QPACK string length overflows usize")
    })?;
    let total = prefix_len.checked_add(len).ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, "QPACK string total length overflow")
    })?;
    if bytes.len() < total {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "truncated QPACK string literal: expected {len} bytes, have {}",
                bytes.len() - prefix_len
            ),
        ));
    }
    let s = String::from_utf8(bytes[prefix_len..total].to_vec()).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid UTF-8 in QPACK header string: {e}"),
        )
    })?;
    Ok((s, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_varint_roundtrips_all_four_widths_and_rejects_overflow() {
        let cases: &[(u64, usize)] = &[
            (0, 1),
            (37, 1),
            (63, 1),
            (64, 2),
            (15_293, 2),
            (16_383, 2),
            (16_384, 4),
            (494_878_333, 4),
            (1_073_741_823, 4),
            (1_073_741_824, 8),
            (151_288_809_941_952_652, 8),
            (QUIC_VARINT_MAX, 8),
        ];

        for &(val, expected_len) in cases {
            let encoded = encode_quic_varint(val).unwrap();
            assert_eq!(encoded.len(), expected_len, "value {val}");
            let (decoded, consumed) = decode_quic_varint(&encoded).unwrap();
            assert_eq!(decoded, val);
            assert_eq!(consumed, expected_len);
        }

        assert!(encode_quic_varint(QUIC_VARINT_MAX + 1).is_err());
        assert!(decode_quic_varint(&[]).is_err());
        assert!(decode_quic_varint(&[0x40]).is_err()); // 2-byte varint with 1 byte
    }

    #[test]
    fn http3_frame_and_settings_roundtrip_preserving_order() {
        let frame = Http3Frame {
            frame_type: HTTP3_FRAME_DATA,
            payload: b"hello-h3-quic".to_vec(),
        };
        let wire = encode_http3_frame(&frame).unwrap();
        let (decoded, consumed) = decode_http3_frame(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded, frame);

        let settings = Http3Settings {
            entries: vec![
                (0x01, 4096),   // SETTINGS_QPACK_MAX_TABLE_CAPACITY
                (0x06, 262144), // SETTINGS_MAX_FIELD_SECTION_SIZE
                (0x07, 100),    // SETTINGS_QPACK_BLOCKED_STREAMS
            ],
        };
        let settings_wire = encode_http3_settings(&settings).unwrap();
        let (settings_frame, s_consumed) = decode_http3_frame(&settings_wire).unwrap();
        assert_eq!(s_consumed, settings_wire.len());
        assert_eq!(settings_frame.frame_type, HTTP3_FRAME_SETTINGS);
        let decoded_settings = decode_http3_settings(&settings_frame.payload).unwrap();
        assert_eq!(decoded_settings, settings);
    }

    #[test]
    fn qpack_static_and_literal_headers_roundtrip_preserving_exact_order() {
        let headers = vec![
            OrderedHeader::new(":method", "POST"),
            OrderedHeader::new(":scheme", "https"),
            OrderedHeader::new(":authority", "api.example.com"),
            OrderedHeader::new(":path", "/v1/orders?limit=25"),
            OrderedHeader::new("content-type", "application/json"),
            OrderedHeader::new("x-custom-trace", "trace-abc-123"),
            OrderedHeader::new("x-custom-long-header-name", "value-with-extra-bytes-0123456789"),
        ];

        let encoded = encode_qpack_headers(&headers).unwrap();
        // Verify static exact matches compressed smaller than raw text.
        assert!(encoded.len() < 160);
        let decoded = decode_qpack_headers(&encoded).unwrap();
        assert_eq!(decoded, headers);
    }
}
