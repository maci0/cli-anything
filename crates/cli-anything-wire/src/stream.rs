use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::StreamFrame;

/// Parses a Server-Sent Events (SSE) response body into canonical [`StreamFrame`] items
/// following the WHATWG EventSource specification (`id:`, `event:`, `data:`, `retry:`).
pub fn parse_sse_frames(body: &str) -> Vec<StreamFrame> {
    let mut frames = Vec::new();
    let mut event_type: Option<String> = None;
    let mut data_lines: Vec<String> = Vec::new();
    let mut last_event_id: Option<String> = None;
    let mut retry_ms: Option<u64> = None;

    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    for line in normalized.split('\n') {
        if line.is_empty() {
            dispatch_sse_event(
                &mut frames,
                &mut event_type,
                &mut data_lines,
                &last_event_id,
                retry_ms,
            );
            continue;
        }
        if line.starts_with(':') {
            // Comment / keep-alive heartbeat line.
            continue;
        }
        let (field, raw_val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => {
                event_type = Some(raw_val.to_string());
            }
            "data" => {
                data_lines.push(raw_val.to_string());
            }
            "id" => {
                if !raw_val.contains('\0') {
                    last_event_id = Some(raw_val.to_string());
                }
            }
            "retry" => {
                if !raw_val.is_empty() && raw_val.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(ms) = raw_val.parse::<u64>()
                {
                    retry_ms = Some(ms);
                }
            }
            _ => {}
        }
    }

    // Flush any trailing event that wasn't terminated by a blank line.
    if !data_lines.is_empty() {
        dispatch_sse_event(
            &mut frames,
            &mut event_type,
            &mut data_lines,
            &last_event_id,
            retry_ms,
        );
    }

    frames
}

fn dispatch_sse_event(
    frames: &mut Vec<StreamFrame>,
    event_type: &mut Option<String>,
    data_lines: &mut Vec<String>,
    _last_event_id: &Option<String>,
    retry_ms: Option<u64>,
) {
    if data_lines.is_empty() {
        *event_type = None;
        return;
    }
    let frame_type = event_type
        .take()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "message".to_string());
    let payload = data_lines.join("\n");
    data_lines.clear();
    frames.push(StreamFrame {
        direction: "server_to_client".to_string(),
        frame_type,
        payload,
        offset_ms: retry_ms.unwrap_or(0),
    });
}

/// Renders a slice of [`StreamFrame`] values back into canonical WHATWG SSE wire format.
pub fn render_sse_frames(frames: &[StreamFrame]) -> String {
    let mut out = String::new();
    for frame in frames {
        if !frame.frame_type.is_empty() && frame.frame_type != "message" {
            out.push_str("event: ");
            out.push_str(&frame.frame_type);
            out.push('\n');
        }
        if frame.offset_ms > 0 {
            out.push_str(&format!("retry: {}\n", frame.offset_ms));
        }
        if frame.payload.is_empty() {
            out.push_str("data:\n");
        } else {
            for line in frame.payload.split('\n') {
                out.push_str("data: ");
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push('\n');
    }
    out
}

/// Decodes a single RFC 6455 WebSocket frame from `bytes`, returning the decoded
/// [`StreamFrame`] and the total number of wire bytes consumed.
pub fn decode_ws_frame(bytes: &[u8]) -> Result<(StreamFrame, usize), ToolError> {
    if bytes.len() < 2 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "truncated WebSocket frame: need at least 2 header bytes",
        ));
    }

    let b0 = bytes[0];
    let b1 = bytes[1];
    let opcode = b0 & 0x0f;
    let masked = (b1 & 0x80) != 0;
    let len7 = b1 & 0x7f;

    let (payload_len, mut offset): (usize, usize) = match len7 {
        0..=125 => (usize::from(len7), 2),
        126 => {
            if bytes.len() < 4 {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    "truncated WebSocket frame: missing 16-bit extended length",
                ));
            }
            let len = u16::from_be_bytes([bytes[2], bytes[3]]);
            (usize::from(len), 4)
        }
        127 => {
            if bytes.len() < 10 {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    "truncated WebSocket frame: missing 64-bit extended length",
                ));
            }
            let raw_len = u64::from_be_bytes([
                bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
            ]);
            let len = usize::try_from(raw_len).map_err(|_| {
                ToolError::new(ErrorKind::Usage, "WebSocket frame length overflows usize")
            })?;
            (len, 10)
        }
        _ => {
            return Err(ToolError::new(
                ErrorKind::Usage,
                "invalid WebSocket 7-bit length",
            ));
        }
    };

    let mask_key = if masked {
        if bytes.len() < offset + 4 {
            return Err(ToolError::new(
                ErrorKind::Usage,
                "truncated WebSocket frame: missing 4-byte masking key",
            ));
        }
        let key = [
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ];
        offset += 4;
        Some(key)
    } else {
        None
    };

    let total_len = offset.checked_add(payload_len).ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, "WebSocket frame total length overflow")
    })?;
    if bytes.len() < total_len {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "truncated WebSocket frame: expected {total_len} bytes, got {}",
                bytes.len()
            ),
        ));
    }

    let mut payload_bytes = bytes[offset..total_len].to_vec();
    if let Some(mask) = mask_key {
        for (idx, byte) in payload_bytes.iter_mut().enumerate() {
            *byte ^= mask[idx % 4];
        }
    }

    let frame_type = match opcode {
        0x0 => "continuation",
        0x1 => "text",
        0x2 => "binary",
        0x8 => "close",
        0x9 => "ping",
        0xa => "pong",
        other => {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("unsupported WebSocket opcode: 0x{other:x}"),
            ));
        }
    };

    let payload = if opcode == 0x1 {
        String::from_utf8(payload_bytes).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!("invalid UTF-8 in WebSocket text frame: {e}"),
            )
        })?
    } else {
        BASE64_STANDARD.encode(&payload_bytes)
    };

    let direction = if masked {
        "client_to_server"
    } else {
        "server_to_client"
    };

    Ok((
        StreamFrame {
            direction: direction.to_string(),
            frame_type: frame_type.to_string(),
            payload,
            offset_ms: 0,
        },
        total_len,
    ))
}

/// Encodes an unmasked RFC 6455 WebSocket text frame (FIN=1, opcode=0x1).
pub fn encode_ws_text_frame(payload: &str) -> Vec<u8> {
    let data = payload.as_bytes();
    let mut out = Vec::with_capacity(data.len() + 10);
    out.push(0x81); // FIN=1, opcode=0x1 (text)
    if data.len() < 126 {
        out.push(data.len() as u8);
    } else if let Ok(len16) = u16::try_from(data.len()) {
        out.push(126);
        out.extend_from_slice(&len16.to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(data.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parse_and_render_round_trip() {
        let raw = ": keep-alive\n\
                   id: 42\n\
                   event: delta\n\
                   retry: 1500\n\
                   data: {\"token\":\"hello\"}\n\
                   data: {\"token\":\"world\"}\n\
                   \n\
                   data: done\n\n";
        let frames = parse_sse_frames(raw);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].frame_type, "delta");
        assert_eq!(frames[0].offset_ms, 1500);
        assert_eq!(
            frames[0].payload,
            "{\"token\":\"hello\"}\n{\"token\":\"world\"}"
        );
        assert_eq!(frames[1].frame_type, "message");
        assert_eq!(frames[1].payload, "done");

        let rendered = render_sse_frames(&frames);
        let reparsed = parse_sse_frames(&rendered);
        assert_eq!(frames, reparsed);
    }

    #[test]
    fn ws_encode_and_decode_unmasked_and_extended_lengths() {
        let short = encode_ws_text_frame("hello ws");
        let (frame, consumed) = decode_ws_frame(&short).unwrap();
        assert_eq!(consumed, short.len());
        assert_eq!(frame.direction, "server_to_client");
        assert_eq!(frame.frame_type, "text");
        assert_eq!(frame.payload, "hello ws");

        let medium_text = "a".repeat(300);
        let medium = encode_ws_text_frame(&medium_text);
        let (mframe, mconsumed) = decode_ws_frame(&medium).unwrap();
        assert_eq!(mconsumed, medium.len());
        assert_eq!(mframe.payload, medium_text);
    }

    #[test]
    fn ws_decode_masked_client_frame() {
        let msg = b"secret-ping";
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut wire = vec![0x81, 0x80 | (msg.len() as u8)];
        wire.extend_from_slice(&mask);
        for (i, &b) in msg.iter().enumerate() {
            wire.push(b ^ mask[i % 4]);
        }

        let (frame, consumed) = decode_ws_frame(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(frame.direction, "client_to_server");
        assert_eq!(frame.frame_type, "text");
        assert_eq!(frame.payload, "secret-ping");
    }
}
