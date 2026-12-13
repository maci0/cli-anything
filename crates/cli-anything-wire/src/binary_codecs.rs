use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cli_anything_evidence::{ErrorKind, ToolError};
use serde_json::{Map, Number, Value};

const MAX_NESTING_DEPTH: usize = 128;

/// Decodes a single MessagePack value from `bytes` into a [`serde_json::Value`].
///
/// Supports `nil`, `bool`, positive/negative fixint, `int8`/`16`/`32`/`64`,
/// `uint8`/`16`/`32`/`64`, `float32`/`64`, `fixstr`/`str8`/`16`/`32`,
/// `bin8`/`16`/`32` (encoded as standard base64 strings), `fixarray`/`array16`/`32`,
/// and `fixmap`/`map16`/`32`.
pub fn decode_msgpack(bytes: &[u8]) -> Result<Value, ToolError> {
    if bytes.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "cannot decode empty MessagePack payload",
        ));
    }
    let mut pos = 0usize;
    let val = decode_msgpack_at(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "trailing bytes in MessagePack payload: consumed {pos} of {} bytes",
                bytes.len()
            ),
        ));
    }
    Ok(val)
}

/// Encodes a [`serde_json::Value`] into compact MessagePack binary format.
pub fn encode_msgpack(val: &Value) -> Result<Vec<u8>, ToolError> {
    let mut out = Vec::new();
    encode_msgpack_into(val, &mut out, 0)?;
    Ok(out)
}

fn read_u8(bytes: &[u8], pos: &mut usize, ctx: &str) -> Result<u8, ToolError> {
    let b = *bytes
        .get(*pos)
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, format!("truncated {ctx}")))?;
    *pos += 1;
    Ok(b)
}

fn read_slice<'a>(bytes: &'a [u8], pos: &mut usize, len: usize, ctx: &str) -> Result<&'a [u8], ToolError> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, format!("length overflow in {ctx}")))?;
    if end > bytes.len() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("truncated {ctx}: need {len} bytes, have {}", bytes.len() - *pos),
        ));
    }
    let slice = &bytes[*pos..end];
    *pos = end;
    Ok(slice)
}

fn read_be_u16(bytes: &[u8], pos: &mut usize, ctx: &str) -> Result<u16, ToolError> {
    let s = read_slice(bytes, pos, 2, ctx)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn read_be_u32(bytes: &[u8], pos: &mut usize, ctx: &str) -> Result<u32, ToolError> {
    let s = read_slice(bytes, pos, 4, ctx)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_be_u64(bytes: &[u8], pos: &mut usize, ctx: &str) -> Result<u64, ToolError> {
    let s = read_slice(bytes, pos, 8, ctx)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn decode_msgpack_at(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<Value, ToolError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "MessagePack nesting depth limit exceeded",
        ));
    }
    let marker = read_u8(bytes, pos, "msgpack marker")?;
    match marker {
        // Positive fixint (0x00..=0x7f)
        0x00..=0x7f => Ok(Value::Number(Number::from(marker))),
        // Fixmap (0x80..=0x8f)
        0x80..=0x8f => decode_msgpack_map(bytes, pos, usize::from(marker & 0x0f), depth + 1),
        // Fixarray (0x90..=0x9f)
        0x90..=0x9f => decode_msgpack_array(bytes, pos, usize::from(marker & 0x0f), depth + 1),
        // Fixstr (0xa0..=0xbf)
        0xa0..=0xbf => decode_msgpack_str(bytes, pos, usize::from(marker & 0x1f)),
        // Nil
        0xc0 => Ok(Value::Null),
        // Never used
        0xc1 => Err(ToolError::new(
            ErrorKind::Usage,
            "invalid MessagePack marker 0xc1",
        )),
        // False / True
        0xc2 => Ok(Value::Bool(false)),
        0xc3 => Ok(Value::Bool(true)),
        // bin8 / bin16 / bin32 -> base64 string
        0xc4 => {
            let len = usize::from(read_u8(bytes, pos, "msgpack bin8 length")?);
            let data = read_slice(bytes, pos, len, "msgpack bin8 payload")?;
            Ok(Value::String(BASE64_STANDARD.encode(data)))
        }
        0xc5 => {
            let len = usize::from(read_be_u16(bytes, pos, "msgpack bin16 length")?);
            let data = read_slice(bytes, pos, len, "msgpack bin16 payload")?;
            Ok(Value::String(BASE64_STANDARD.encode(data)))
        }
        0xc6 => {
            let len = usize::try_from(read_be_u32(bytes, pos, "msgpack bin32 length")?)
                .map_err(|_| ToolError::new(ErrorKind::Usage, "msgpack bin32 length overflow"))?;
            let data = read_slice(bytes, pos, len, "msgpack bin32 payload")?;
            Ok(Value::String(BASE64_STANDARD.encode(data)))
        }
        // float32 / float64
        0xca => {
            let bits = read_be_u32(bytes, pos, "msgpack float32")?;
            let f = f64::from(f32::from_bits(bits));
            let n = Number::from_f64(f).ok_or_else(|| {
                ToolError::new(ErrorKind::Usage, "non-finite float32 in MessagePack")
            })?;
            Ok(Value::Number(n))
        }
        0xcb => {
            let bits = read_be_u64(bytes, pos, "msgpack float64")?;
            let f = f64::from_bits(bits);
            let n = Number::from_f64(f).ok_or_else(|| {
                ToolError::new(ErrorKind::Usage, "non-finite float64 in MessagePack")
            })?;
            Ok(Value::Number(n))
        }
        // uint8 / uint16 / uint32 / uint64
        0xcc => Ok(Value::Number(Number::from(read_u8(
            bytes,
            pos,
            "msgpack uint8",
        )?))),
        0xcd => Ok(Value::Number(Number::from(read_be_u16(
            bytes,
            pos,
            "msgpack uint16",
        )?))),
        0xce => Ok(Value::Number(Number::from(read_be_u32(
            bytes,
            pos,
            "msgpack uint32",
        )?))),
        0xcf => Ok(Value::Number(Number::from(read_be_u64(
            bytes,
            pos,
            "msgpack uint64",
        )?))),
        // int8 / int16 / int32 / int64
        0xd0 => {
            let v = read_u8(bytes, pos, "msgpack int8")? as i8;
            Ok(Value::Number(Number::from(v)))
        }
        0xd1 => {
            let v = read_be_u16(bytes, pos, "msgpack int16")? as i16;
            Ok(Value::Number(Number::from(v)))
        }
        0xd2 => {
            let v = read_be_u32(bytes, pos, "msgpack int32")? as i32;
            Ok(Value::Number(Number::from(v)))
        }
        0xd3 => {
            let v = read_be_u64(bytes, pos, "msgpack int64")? as i64;
            Ok(Value::Number(Number::from(v)))
        }
        // str8 / str16 / str32
        0xd9 => {
            let len = usize::from(read_u8(bytes, pos, "msgpack str8 length")?);
            decode_msgpack_str(bytes, pos, len)
        }
        0xda => {
            let len = usize::from(read_be_u16(bytes, pos, "msgpack str16 length")?);
            decode_msgpack_str(bytes, pos, len)
        }
        0xdb => {
            let len = usize::try_from(read_be_u32(bytes, pos, "msgpack str32 length")?)
                .map_err(|_| ToolError::new(ErrorKind::Usage, "msgpack str32 length overflow"))?;
            decode_msgpack_str(bytes, pos, len)
        }
        // array16 / array32
        0xdc => {
            let len = usize::from(read_be_u16(bytes, pos, "msgpack array16 length")?);
            decode_msgpack_array(bytes, pos, len, depth + 1)
        }
        0xdd => {
            let len = usize::try_from(read_be_u32(bytes, pos, "msgpack array32 length")?)
                .map_err(|_| ToolError::new(ErrorKind::Usage, "msgpack array32 length overflow"))?;
            decode_msgpack_array(bytes, pos, len, depth + 1)
        }
        // map16 / map32
        0xde => {
            let len = usize::from(read_be_u16(bytes, pos, "msgpack map16 length")?);
            decode_msgpack_map(bytes, pos, len, depth + 1)
        }
        0xdf => {
            let len = usize::try_from(read_be_u32(bytes, pos, "msgpack map32 length")?)
                .map_err(|_| ToolError::new(ErrorKind::Usage, "msgpack map32 length overflow"))?;
            decode_msgpack_map(bytes, pos, len, depth + 1)
        }
        // Negative fixint (0xe0..=0xff)
        0xe0..=0xff => Ok(Value::Number(Number::from(marker as i8))),
        // Unsupported ext markers (0xc7..=0xc9, 0xd4..=0xd8)
        other => Err(ToolError::new(
            ErrorKind::Usage,
            format!("unsupported MessagePack marker 0x{other:02x}"),
        )),
    }
}

fn decode_msgpack_str(bytes: &[u8], pos: &mut usize, len: usize) -> Result<Value, ToolError> {
    let data = read_slice(bytes, pos, len, "msgpack string")?;
    let s = std::str::from_utf8(data).map_err(|e| {
        ToolError::new(ErrorKind::Usage, format!("invalid UTF-8 in MessagePack string: {e}"))
    })?;
    Ok(Value::String(s.to_string()))
}

fn decode_msgpack_array(
    bytes: &[u8],
    pos: &mut usize,
    len: usize,
    depth: usize,
) -> Result<Value, ToolError> {
    let mut items = Vec::with_capacity(len.min(1024));
    for _ in 0..len {
        items.push(decode_msgpack_at(bytes, pos, depth)?);
    }
    Ok(Value::Array(items))
}

fn decode_msgpack_map(
    bytes: &[u8],
    pos: &mut usize,
    len: usize,
    depth: usize,
) -> Result<Value, ToolError> {
    let mut map = Map::new();
    for _ in 0..len {
        let key_val = decode_msgpack_at(bytes, pos, depth)?;
        let key = value_to_map_key(key_val);
        let val = decode_msgpack_at(bytes, pos, depth)?;
        map.insert(key, val);
    }
    Ok(Value::Object(map))
}

fn value_to_map_key(val: Value) -> String {
    match val {
        Value::String(s) => s,
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

fn encode_msgpack_into(val: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), ToolError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "MessagePack encoding nesting depth limit exceeded",
        ));
    }
    match val {
        Value::Null => out.push(0xc0),
        Value::Bool(false) => out.push(0xc2),
        Value::Bool(true) => out.push(0xc3),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                if u <= 0x7f {
                    out.push(u as u8);
                } else if let Ok(v) = u8::try_from(u) {
                    out.push(0xcc);
                    out.push(v);
                } else if let Ok(v) = u16::try_from(u) {
                    out.push(0xcd);
                    out.extend_from_slice(&v.to_be_bytes());
                } else if let Ok(v) = u32::try_from(u) {
                    out.push(0xce);
                    out.extend_from_slice(&v.to_be_bytes());
                } else {
                    out.push(0xcf);
                    out.extend_from_slice(&u.to_be_bytes());
                }
            } else if let Some(i) = n.as_i64() {
                if (-32..0).contains(&i) {
                    out.push((i as i8) as u8);
                } else if let Ok(v) = i8::try_from(i) {
                    out.push(0xd0);
                    out.push(v as u8);
                } else if let Ok(v) = i16::try_from(i) {
                    out.push(0xd1);
                    out.extend_from_slice(&v.to_be_bytes());
                } else if let Ok(v) = i32::try_from(i) {
                    out.push(0xd2);
                    out.extend_from_slice(&v.to_be_bytes());
                } else {
                    out.push(0xd3);
                    out.extend_from_slice(&i.to_be_bytes());
                }
            } else if let Some(f) = n.as_f64() {
                out.push(0xcb);
                out.extend_from_slice(&f.to_be_bytes());
            } else {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    "unsupported JSON number for MessagePack encoding",
                ));
            }
        }
        Value::String(s) => encode_msgpack_str(s, out)?,
        Value::Array(arr) => {
            let len = arr.len();
            if len <= 15 {
                out.push(0x90 | (len as u8));
            } else if let Ok(v) = u16::try_from(len) {
                out.push(0xdc);
                out.extend_from_slice(&v.to_be_bytes());
            } else if let Ok(v) = u32::try_from(len) {
                out.push(0xdd);
                out.extend_from_slice(&v.to_be_bytes());
            } else {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    "array too large for MessagePack encoding",
                ));
            }
            for item in arr {
                encode_msgpack_into(item, out, depth + 1)?;
            }
        }
        Value::Object(map) => {
            let len = map.len();
            if len <= 15 {
                out.push(0x80 | (len as u8));
            } else if let Ok(v) = u16::try_from(len) {
                out.push(0xde);
                out.extend_from_slice(&v.to_be_bytes());
            } else if let Ok(v) = u32::try_from(len) {
                out.push(0xdf);
                out.extend_from_slice(&v.to_be_bytes());
            } else {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    "map too large for MessagePack encoding",
                ));
            }
            for (k, v) in map {
                encode_msgpack_str(k, out)?;
                encode_msgpack_into(v, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn encode_msgpack_str(s: &str, out: &mut Vec<u8>) -> Result<(), ToolError> {
    let len = s.len();
    if len <= 31 {
        out.push(0xa0 | (len as u8));
    } else if let Ok(v) = u8::try_from(len) {
        out.push(0xd9);
        out.push(v);
    } else if let Ok(v) = u16::try_from(len) {
        out.push(0xda);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(len) {
        out.push(0xdb);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "string too large for MessagePack encoding",
        ));
    }
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

/// Decodes a single RFC 8949 CBOR value from `bytes` into a [`serde_json::Value`].
///
/// Supports major types 0..=7: unsigned integers, negative integers, byte strings
/// (encoded as standard base64 strings), UTF-8 text strings, arrays, maps, semantic
/// tags (unwrapped transparently), and simple/float values (`bool`, `null`, `f16`/`f32`/`f64`).
pub fn decode_cbor(bytes: &[u8]) -> Result<Value, ToolError> {
    if bytes.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "cannot decode empty CBOR payload",
        ));
    }
    let mut pos = 0usize;
    let val = decode_cbor_at(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!(
                "trailing bytes in CBOR payload: consumed {pos} of {} bytes",
                bytes.len()
            ),
        ));
    }
    Ok(val)
}

/// Encodes a [`serde_json::Value`] into RFC 8949 CBOR binary format.
pub fn encode_cbor(val: &Value) -> Result<Vec<u8>, ToolError> {
    let mut out = Vec::new();
    encode_cbor_into(val, &mut out, 0)?;
    Ok(out)
}

fn read_cbor_arg(bytes: &[u8], pos: &mut usize, ai: u8) -> Result<u64, ToolError> {
    match ai {
        0..=23 => Ok(u64::from(ai)),
        24 => Ok(u64::from(read_u8(bytes, pos, "cbor u8 arg")?)),
        25 => Ok(u64::from(read_be_u16(bytes, pos, "cbor u16 arg")?)),
        26 => Ok(u64::from(read_be_u32(bytes, pos, "cbor u32 arg")?)),
        27 => read_be_u64(bytes, pos, "cbor u64 arg"),
        other => Err(ToolError::new(
            ErrorKind::Usage,
            format!("invalid CBOR additional info {other}"),
        )),
    }
}

fn decode_cbor_at(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<Value, ToolError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "CBOR nesting depth limit exceeded",
        ));
    }
    let initial = read_u8(bytes, pos, "cbor initial byte")?;
    let major = initial >> 5;
    let ai = initial & 0x1f;

    match major {
        // Major 0: Unsigned integer
        0 => {
            let n = read_cbor_arg(bytes, pos, ai)?;
            Ok(Value::Number(Number::from(n)))
        }
        // Major 1: Negative integer (-1 - n)
        1 => {
            let n = read_cbor_arg(bytes, pos, ai)?;
            let signed: i128 = -1 - i128::from(n);
            let v = i64::try_from(signed).map_err(|_| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("CBOR negative integer out of i64 range: {signed}"),
                )
            })?;
            Ok(Value::Number(Number::from(v)))
        }
        // Major 2: Byte string -> base64 string
        2 => {
            let len_u64 = read_cbor_arg(bytes, pos, ai)?;
            let len = usize::try_from(len_u64)
                .map_err(|_| ToolError::new(ErrorKind::Usage, "CBOR byte string length overflow"))?;
            let data = read_slice(bytes, pos, len, "cbor byte string")?;
            Ok(Value::String(BASE64_STANDARD.encode(data)))
        }
        // Major 3: UTF-8 text string
        3 => {
            let len_u64 = read_cbor_arg(bytes, pos, ai)?;
            let len = usize::try_from(len_u64)
                .map_err(|_| ToolError::new(ErrorKind::Usage, "CBOR text string length overflow"))?;
            let data = read_slice(bytes, pos, len, "cbor text string")?;
            let s = std::str::from_utf8(data).map_err(|e| {
                ToolError::new(ErrorKind::Usage, format!("invalid UTF-8 in CBOR text: {e}"))
            })?;
            Ok(Value::String(s.to_string()))
        }
        // Major 4: Array
        4 => {
            let len_u64 = read_cbor_arg(bytes, pos, ai)?;
            let len = usize::try_from(len_u64)
                .map_err(|_| ToolError::new(ErrorKind::Usage, "CBOR array length overflow"))?;
            let mut items = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                items.push(decode_cbor_at(bytes, pos, depth + 1)?);
            }
            Ok(Value::Array(items))
        }
        // Major 5: Map
        5 => {
            let len_u64 = read_cbor_arg(bytes, pos, ai)?;
            let len = usize::try_from(len_u64)
                .map_err(|_| ToolError::new(ErrorKind::Usage, "CBOR map length overflow"))?;
            let mut map = Map::new();
            for _ in 0..len {
                let k = value_to_map_key(decode_cbor_at(bytes, pos, depth + 1)?);
                let v = decode_cbor_at(bytes, pos, depth + 1)?;
                map.insert(k, v);
            }
            Ok(Value::Object(map))
        }
        // Major 6: Semantic tag (unwrap payload transparently)
        6 => {
            let _tag = read_cbor_arg(bytes, pos, ai)?;
            decode_cbor_at(bytes, pos, depth + 1)
        }
        // Major 7: Simple values & IEEE 754 floats
        7 => match ai {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 | 23 => Ok(Value::Null),
            25 => {
                let half = read_be_u16(bytes, pos, "cbor float16")?;
                let f = decode_f16(half);
                let n = Number::from_f64(f).ok_or_else(|| {
                    ToolError::new(ErrorKind::Usage, "non-finite float16 in CBOR")
                })?;
                Ok(Value::Number(n))
            }
            26 => {
                let bits = read_be_u32(bytes, pos, "cbor float32")?;
                let f = f64::from(f32::from_bits(bits));
                let n = Number::from_f64(f).ok_or_else(|| {
                    ToolError::new(ErrorKind::Usage, "non-finite float32 in CBOR")
                })?;
                Ok(Value::Number(n))
            }
            27 => {
                let bits = read_be_u64(bytes, pos, "cbor float64")?;
                let f = f64::from_bits(bits);
                let n = Number::from_f64(f).ok_or_else(|| {
                    ToolError::new(ErrorKind::Usage, "non-finite float64 in CBOR")
                })?;
                Ok(Value::Number(n))
            }
            other => Err(ToolError::new(
                ErrorKind::Usage,
                format!("unsupported CBOR major 7 additional info {other}"),
            )),
        },
        _ => Err(ToolError::new(ErrorKind::Usage, "invalid CBOR major type")),
    }
}

/// Decodes an IEEE 754 binary16 half-precision float to `f64` per RFC 8949 Appendix D.
fn decode_f16(half: u16) -> f64 {
    let sign = if (half & 0x8000) != 0 { -1.0 } else { 1.0 };
    let exp = ((half >> 10) & 0x1f) as i32;
    let mant = u32::from(half & 0x03ff);
    let val = if exp == 0 {
        f64::from(mant) * 2.0_f64.powi(-24)
    } else if exp != 31 {
        f64::from(mant + 1024) * 2.0_f64.powi(exp - 25)
    } else if mant == 0 {
        f64::INFINITY
    } else {
        f64::NAN
    };
    sign * val
}

fn write_cbor_head(major: u8, arg: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if arg <= 23 {
        out.push(prefix | (arg as u8));
    } else if let Ok(v) = u8::try_from(arg) {
        out.push(prefix | 24);
        out.push(v);
    } else if let Ok(v) = u16::try_from(arg) {
        out.push(prefix | 25);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(arg) {
        out.push(prefix | 26);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

fn encode_cbor_into(val: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), ToolError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "CBOR encoding nesting depth limit exceeded",
        ));
    }
    match val {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                write_cbor_head(0, u, out);
            } else if let Some(i) = n.as_i64() {
                let arg = (-1i128 - i128::from(i)) as u64;
                write_cbor_head(1, arg, out);
            } else if let Some(f) = n.as_f64() {
                out.push(0xfb);
                out.extend_from_slice(&f.to_be_bytes());
            } else {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    "unsupported JSON number for CBOR encoding",
                ));
            }
        }
        Value::String(s) => {
            write_cbor_head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(arr) => {
            write_cbor_head(4, arr.len() as u64, out);
            for item in arr {
                encode_cbor_into(item, out, depth + 1)?;
            }
        }
        Value::Object(map) => {
            write_cbor_head(5, map.len() as u64, out);
            for (k, v) in map {
                write_cbor_head(3, k.len() as u64, out);
                out.extend_from_slice(k.as_bytes());
                encode_cbor_into(v, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn msgpack_roundtrip_all_json_types() {
        let input = json!({
            "nil": null,
            "t": true,
            "f": false,
            "pos_fix": 42,
            "neg_fix": -17,
            "u8": 200,
            "u16": 40000,
            "u32": 100000,
            "u64": 5_000_000_000u64,
            "i8": -100,
            "i16": -1000,
            "i32": -100000,
            "i64": -5_000_000_000i64,
            "float": 3.25,
            "short_str": "hello",
            "long_str": "a".repeat(300),
            "arr": [1, "two", null, false],
            "nested": { "k": "v" }
        });
        let encoded = encode_msgpack(&input).unwrap();
        let decoded = decode_msgpack(&encoded).unwrap();
        assert_eq!(decoded, input);
    }

    #[test]
    fn msgpack_decodes_bin_as_base64_and_float32() {
        // bin8 with 3 bytes [0xde, 0xad, 0xbe]
        let bin8 = vec![0xc4, 0x03, 0xde, 0xad, 0xbe];
        let val = decode_msgpack(&bin8).unwrap();
        assert_eq!(val, json!(BASE64_STANDARD.encode([0xde, 0xad, 0xbe])));

        // float32 1.5
        let mut f32_bytes = vec![0xca];
        f32_bytes.extend_from_slice(&1.5f32.to_be_bytes());
        assert_eq!(decode_msgpack(&f32_bytes).unwrap(), json!(1.5));
    }

    #[test]
    fn msgpack_rejects_truncated_and_trailing_bytes() {
        assert!(decode_msgpack(&[]).is_err());
        assert!(decode_msgpack(&[0xa5, b'h', b'i']).is_err());
        assert!(decode_msgpack(&[0x01, 0x02]).is_err());
    }

    #[test]
    fn cbor_roundtrip_all_major_types() {
        let input = json!({
            "nil": null,
            "t": true,
            "f": false,
            "zero": 0,
            "small": 23,
            "u8": 200,
            "u16": 65000,
            "u32": 1_000_000,
            "u64": 9_000_000_000u64,
            "neg_small": -1,
            "neg_mid": -500,
            "neg_big": -9_000_000_000i64,
            "float": 2.5,
            "text": "cli-anything",
            "arr": [1, -2, "three", true, null],
            "map": { "nested": 99 }
        });
        let encoded = encode_cbor(&input).unwrap();
        let decoded = decode_cbor(&encoded).unwrap();
        assert_eq!(decoded, input);
    }

    #[test]
    fn cbor_decodes_byte_string_tags_and_f16() {
        // Major 2 (byte string) len 4: [1, 2, 3, 4]
        let bstr = vec![0x44, 0x01, 0x02, 0x03, 0x04];
        assert_eq!(
            decode_cbor(&bstr).unwrap(),
            json!(BASE64_STANDARD.encode([1u8, 2, 3, 4]))
        );

        // Major 6 tag(1) wrapping uint(42): 0xc1, 0x18, 0x2a
        let tagged = vec![0xc1, 0x18, 0x2a];
        assert_eq!(decode_cbor(&tagged).unwrap(), json!(42));

        // Major 7 float16 1.5 -> 0x3e00
        let f16_bytes = vec![0xf9, 0x3e, 0x00];
        assert_eq!(decode_cbor(&f16_bytes).unwrap(), json!(1.5));
    }

    #[test]
    fn cbor_rejects_empty_and_truncated() {
        assert!(decode_cbor(&[]).is_err());
        assert!(decode_cbor(&[0x65, b'a', b'b']).is_err());
        assert!(decode_cbor(&[0x01, 0x02]).is_err());
    }
}
