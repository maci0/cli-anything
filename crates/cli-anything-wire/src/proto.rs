use cli_anything_evidence::{ErrorKind, ToolError};
use serde::{Deserialize, Serialize};

/// Decoded Protobuf wire value for wire types 0, 1, 2, and 5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ProtoValue {
    Varint(u64),
    Fixed64(u64),
    Bytes(Vec<u8>),
    Fixed32(u32),
}

impl ProtoValue {
    /// Returns the UTF-8 string view if this value is length-delimited valid UTF-8.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Bytes(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }

    /// Returns the raw byte slice if this value is length-delimited.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }
}

/// Single decoded field from a raw Protobuf wire-format message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtoField {
    pub number: u32,
    pub wire_type: u8,
    pub value: ProtoValue,
}

/// Summary extracted from a binary `google.protobuf.FileDescriptorSet`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtoDescriptorSummary {
    pub file_names: Vec<String>,
    pub packages: Vec<String>,
    pub messages: Vec<String>,
    pub services: Vec<String>,
}

/// Decodes raw Protobuf wire-format bytes into an ordered list of [`ProtoField`] entries.
pub fn decode_protobuf_wire(bytes: &[u8]) -> Result<Vec<ProtoField>, ToolError> {
    let mut pos = 0usize;
    let mut fields = Vec::new();

    while pos < bytes.len() {
        let (tag, next_pos) = read_varint(bytes, pos)?;
        pos = next_pos;

        let wire_type = (tag & 0x07) as u8;
        let raw_number = tag >> 3;
        let number = u32::try_from(raw_number).map_err(|_| {
            ToolError::new(
                ErrorKind::Usage,
                format!("protobuf field number out of range: {raw_number}"),
            )
        })?;
        if number == 0 {
            return Err(ToolError::new(
                ErrorKind::Usage,
                "protobuf field number 0 is invalid",
            ));
        }

        let value = match wire_type {
            0 => {
                let (v, np) = read_varint(bytes, pos)?;
                pos = np;
                ProtoValue::Varint(v)
            }
            1 => {
                if bytes.len() < pos + 8 {
                    return Err(ToolError::new(
                        ErrorKind::Usage,
                        "truncated protobuf fixed64 field",
                    ));
                }
                let v = u64::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                    bytes[pos + 4],
                    bytes[pos + 5],
                    bytes[pos + 6],
                    bytes[pos + 7],
                ]);
                pos += 8;
                ProtoValue::Fixed64(v)
            }
            2 => {
                let (len_u64, np) = read_varint(bytes, pos)?;
                pos = np;
                let len = usize::try_from(len_u64).map_err(|_| {
                    ToolError::new(ErrorKind::Usage, "protobuf length-delimited size overflow")
                })?;
                let end = pos.checked_add(len).ok_or_else(|| {
                    ToolError::new(ErrorKind::Usage, "protobuf length-delimited offset overflow")
                })?;
                if bytes.len() < end {
                    return Err(ToolError::new(
                        ErrorKind::Usage,
                        format!(
                            "truncated protobuf length-delimited field: need {end} bytes, have {}",
                            bytes.len()
                        ),
                    ));
                }
                let slice = bytes[pos..end].to_vec();
                pos = end;
                ProtoValue::Bytes(slice)
            }
            5 => {
                if bytes.len() < pos + 4 {
                    return Err(ToolError::new(
                        ErrorKind::Usage,
                        "truncated protobuf fixed32 field",
                    ));
                }
                let v = u32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]);
                pos += 4;
                ProtoValue::Fixed32(v)
            }
            other => {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    format!("unsupported protobuf wire type: {other}"),
                ));
            }
        };

        fields.push(ProtoField {
            number,
            wire_type,
            value,
        });
    }

    Ok(fields)
}

/// Encodes an ordered list of [`ProtoField`] entries into standard Protobuf wire bytes.
pub fn encode_protobuf_wire(fields: &[ProtoField]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        let wire_type = match &field.value {
            ProtoValue::Varint(_) => 0u8,
            ProtoValue::Fixed64(_) => 1u8,
            ProtoValue::Bytes(_) => 2u8,
            ProtoValue::Fixed32(_) => 5u8,
        };
        let tag = (u64::from(field.number) << 3) | u64::from(wire_type);
        write_varint(tag, &mut out);
        match &field.value {
            ProtoValue::Varint(v) => write_varint(*v, &mut out),
            ProtoValue::Fixed64(v) => out.extend_from_slice(&v.to_le_bytes()),
            ProtoValue::Bytes(b) => {
                write_varint(b.len() as u64, &mut out);
                out.extend_from_slice(b);
            }
            ProtoValue::Fixed32(v) => out.extend_from_slice(&v.to_le_bytes()),
        }
    }
    out
}

/// Decodes a 5-byte length-prefixed gRPC message frame (`compressed: u8`, `len: u32 BE`, `payload`).
pub fn decode_grpc_frame(bytes: &[u8]) -> Result<(bool, Vec<u8>), ToolError> {
    if bytes.len() < 5 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("truncated gRPC frame header: need 5 bytes, got {}", bytes.len()),
        ));
    }
    let compressed = match bytes[0] {
        0 => false,
        1 => true,
        other => {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("invalid gRPC compression flag: {other}"),
            ));
        }
    };
    let msg_len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    let total = 5usize.checked_add(msg_len).ok_or_else(|| {
        ToolError::new(ErrorKind::Usage, "gRPC frame length overflow")
    })?;
    if bytes.len() < total {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "truncated gRPC frame payload: expected {total} bytes, got {}",
                bytes.len()
            ),
        ));
    }
    Ok((compressed, bytes[5..total].to_vec()))
}

/// Encodes a 5-byte length-prefixed gRPC frame.
pub fn encode_grpc_frame(compressed: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(u8::from(compressed));
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Inspects a binary `google.protobuf.FileDescriptorSet` wire payload directly without
/// external protobuf runtimes, extracting file names, packages, message types, and services.
pub fn inspect_file_descriptor_set(bytes: &[u8]) -> Result<ProtoDescriptorSummary, ToolError> {
    let root_fields = decode_protobuf_wire(bytes)?;
    let mut summary = ProtoDescriptorSummary::default();

    for field in &root_fields {
        // FileDescriptorSet.file = 1 (repeated FileDescriptorProto)
        if field.number == 1
            && let Some(file_bytes) = field.value.as_bytes()
        {
            let file_fields = decode_protobuf_wire(file_bytes)?;
            let mut pkg = String::new();
            for ff in &file_fields {
                if ff.number == 2
                    && let Some(p) = ff.value.as_str()
                    && !p.is_empty()
                {
                    pkg = p.to_string();
                }
            }
            if !pkg.is_empty() && !summary.packages.contains(&pkg) {
                summary.packages.push(pkg.clone());
            }
            for ff in &file_fields {
                match ff.number {
                    // FileDescriptorProto.name = 1
                    1 => {
                        if let Some(name) = ff.value.as_str() {
                            summary.file_names.push(name.to_string());
                        }
                    }
                    // FileDescriptorProto.message_type = 4 (repeated DescriptorProto)
                    4 => {
                        if let Some(msg_bytes) = ff.value.as_bytes() {
                            collect_descriptor_messages(&pkg, msg_bytes, &mut summary.messages)?;
                        }
                    }
                    // FileDescriptorProto.service = 6 (repeated ServiceDescriptorProto)
                    6 => {
                        if let Some(svc_bytes) = ff.value.as_bytes() {
                            let svc_fields = decode_protobuf_wire(svc_bytes)?;
                            for sf in &svc_fields {
                                // ServiceDescriptorProto.name = 1
                                if sf.number == 1
                                    && let Some(name) = sf.value.as_str()
                                {
                                    let qualified = qualify_name(&pkg, name);
                                    summary.services.push(qualified);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(summary)
}

fn collect_descriptor_messages(
    prefix: &str,
    msg_bytes: &[u8],
    out: &mut Vec<String>,
) -> Result<(), ToolError> {
    let fields = decode_protobuf_wire(msg_bytes)?;
    let mut msg_name = String::new();
    for f in &fields {
        // DescriptorProto.name = 1
        if f.number == 1
            && let Some(name) = f.value.as_str()
        {
            msg_name = name.to_string();
            break;
        }
    }
    let qualified = qualify_name(prefix, &msg_name);
    if !qualified.is_empty() {
        out.push(qualified.clone());
    }
    for f in &fields {
        // DescriptorProto.nested_type = 3
        if f.number == 3
            && let Some(nested_bytes) = f.value.as_bytes()
        {
            collect_descriptor_messages(&qualified, nested_bytes, out)?;
        }
    }
    Ok(())
}

fn qualify_name(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else if name.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}.{name}")
    }
}

fn read_varint(bytes: &[u8], mut pos: usize) -> Result<(u64, usize), ToolError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        if pos >= bytes.len() {
            return Err(ToolError::new(
                ErrorKind::Usage,
                "truncated protobuf varint",
            ));
        }
        let b = bytes[pos];
        pos += 1;
        result |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok((result, pos));
        }
        shift += 7;
    }
    Err(ToolError::new(
        ErrorKind::Usage,
        "protobuf varint exceeds 10 bytes",
    ))
}

fn write_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_wire_round_trip_all_wire_types() {
        let fields = vec![
            ProtoField {
                number: 1,
                wire_type: 0,
                value: ProtoValue::Varint(150),
            },
            ProtoField {
                number: 2,
                wire_type: 1,
                value: ProtoValue::Fixed64(0x0102_0304_0506_0708),
            },
            ProtoField {
                number: 3,
                wire_type: 2,
                value: ProtoValue::Bytes(b"testing".to_vec()),
            },
            ProtoField {
                number: 4,
                wire_type: 5,
                value: ProtoValue::Fixed32(0xdead_beef),
            },
        ];

        let encoded = encode_protobuf_wire(&fields);
        let decoded = decode_protobuf_wire(&encoded).unwrap();
        assert_eq!(decoded, fields);
        assert_eq!(decoded[2].value.as_str(), Some("testing"));
    }

    #[test]
    fn grpc_frame_encode_and_decode() {
        let payload = encode_protobuf_wire(&[ProtoField {
            number: 1,
            wire_type: 2,
            value: ProtoValue::Bytes(b"ping".to_vec()),
        }]);
        let frame = encode_grpc_frame(false, &payload);
        assert_eq!(frame.len(), 5 + payload.len());

        let (compressed, decoded_payload) = decode_grpc_frame(&frame).unwrap();
        assert!(!compressed);
        assert_eq!(decoded_payload, payload);
    }

    #[test]
    fn inspect_file_descriptor_set_extracts_metadata() {
        let nested_msg = encode_protobuf_wire(&[ProtoField {
            number: 1,
            wire_type: 2,
            value: ProtoValue::Bytes(b"Meta".to_vec()),
        }]);
        let todo_msg = encode_protobuf_wire(&[
            ProtoField {
                number: 1,
                wire_type: 2,
                value: ProtoValue::Bytes(b"Todo".to_vec()),
            },
            ProtoField {
                number: 3,
                wire_type: 2,
                value: ProtoValue::Bytes(nested_msg),
            },
        ]);
        let svc = encode_protobuf_wire(&[ProtoField {
            number: 1,
            wire_type: 2,
            value: ProtoValue::Bytes(b"TodoService".to_vec()),
        }]);
        let file_desc = encode_protobuf_wire(&[
            ProtoField {
                number: 1,
                wire_type: 2,
                value: ProtoValue::Bytes(b"acme/v1/todo.proto".to_vec()),
            },
            ProtoField {
                number: 2,
                wire_type: 2,
                value: ProtoValue::Bytes(b"acme.v1".to_vec()),
            },
            ProtoField {
                number: 4,
                wire_type: 2,
                value: ProtoValue::Bytes(todo_msg),
            },
            ProtoField {
                number: 6,
                wire_type: 2,
                value: ProtoValue::Bytes(svc),
            },
        ]);
        let fds = encode_protobuf_wire(&[ProtoField {
            number: 1,
            wire_type: 2,
            value: ProtoValue::Bytes(file_desc),
        }]);

        let summary = inspect_file_descriptor_set(&fds).unwrap();
        assert_eq!(summary.file_names, vec!["acme/v1/todo.proto"]);
        assert_eq!(summary.packages, vec!["acme.v1"]);
        assert_eq!(summary.messages, vec!["acme.v1.Todo", "acme.v1.Todo.Meta"]);
        assert_eq!(summary.services, vec!["acme.v1.TodoService"]);
    }
}
