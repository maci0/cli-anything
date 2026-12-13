//! Authorized-Deep static inspection for Android APK and iOS IPA/bundle archives.
//!
//! Pure-Rust ZIP archive reader (EOCD + Central Directory + Local File Headers) supporting
//! STORED entries natively without external decompression crates or `unsafe` code.
//! Strictly read-only static inspection — never patches binaries or bypasses SSL pinning.

use crate::{enforce_policy, extract_js_routes};
use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::PolicyMode;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Summary of static inspection of an Android APK archive (`AuthorizedDeep`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidApkReport {
    pub entries: Vec<String>,
    pub endpoints: Vec<String>,
    pub proto_files: Vec<String>,
    pub has_network_security_config: bool,
    pub has_android_manifest: bool,
}

/// Summary of static inspection of an iOS IPA archive (`AuthorizedDeep`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosBundleReport {
    pub entries: Vec<String>,
    pub bundle_id: Option<String>,
    pub url_schemes: Vec<String>,
    pub ats_domains: Vec<String>,
    pub endpoints: Vec<String>,
}

/// Deterministic authorized capture setup plan for Android (`adb`) or iOS Simulator (`xcrun`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCapturePlan {
    pub platform: String,
    pub tool: String,
    pub available: bool,
    pub commands: Vec<String>,
    pub policy_notes: Vec<String>,
}

#[derive(Debug)]
struct ZipEntry<'a> {
    name: String,
    compression_method: u16,
    data: Option<&'a [u8]>,
}

const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_CD_HEADER: u32 = 0x0201_4b50;
const SIG_LOCAL_HEADER: u32 = 0x0403_4b50;

/// Inspects raw Android APK bytes (ZIP archive) under `AuthorizedDeep` policy.
///
/// Strictly refuses execution in `CleanRoom` mode and never performs SSL-pinning bypasses.
pub fn inspect_android_apk_bytes(
    source_name: &str,
    apk_bytes: &[u8],
    policy: PolicyMode,
) -> Result<AndroidApkReport, ToolError> {
    enforce_policy("android-apk", policy)?;

    let zip_entries = parse_zip_entries(source_name, apk_bytes)?;
    let mut entries = Vec::with_capacity(zip_entries.len());
    let mut endpoints = BTreeSet::new();
    let mut proto_files = Vec::new();
    let mut has_network_security_config = false;
    let mut has_android_manifest = false;

    for entry in &zip_entries {
        entries.push(entry.name.clone());
        let lower = entry.name.to_ascii_lowercase();

        if entry.name == "AndroidManifest.xml" || lower.ends_with("/androidmanifest.xml") {
            has_android_manifest = true;
        }
        if lower.contains("network_security_config") {
            has_network_security_config = true;
        }
        if lower.ends_with(".proto") {
            proto_files.push(entry.name.clone());
        }

        if let Some(payload) = entry.data {
            if is_binary_axml(payload) {
                for s in extract_axml_strings(payload) {
                    collect_endpoints_from_text(&s, &mut endpoints);
                }
            } else if is_scannable_text_entry(&lower) {
                if let Ok(text) = std::str::from_utf8(payload) {
                    collect_endpoints_from_text(text, &mut endpoints);
                } else {
                    let lossy = String::from_utf8_lossy(payload);
                    collect_endpoints_from_text(&lossy, &mut endpoints);
                }
            }
        }
    }

    proto_files.sort();

    Ok(AndroidApkReport {
        entries,
        endpoints: endpoints.into_iter().collect(),
        proto_files,
        has_network_security_config,
        has_android_manifest,
    })
}

/// Inspects raw iOS IPA bytes (ZIP archive) under `AuthorizedDeep` policy.
pub fn inspect_ios_ipa_bytes(
    source_name: &str,
    ipa_bytes: &[u8],
    policy: PolicyMode,
) -> Result<IosBundleReport, ToolError> {
    enforce_policy("ios-bundle", policy)?;

    let zip_entries = parse_zip_entries(source_name, ipa_bytes)?;
    let mut entries = Vec::with_capacity(zip_entries.len());
    let mut bundle_id: Option<String> = None;
    let mut url_schemes = BTreeSet::new();
    let mut ats_domains = BTreeSet::new();
    let mut endpoints = BTreeSet::new();

    for entry in &zip_entries {
        entries.push(entry.name.clone());
        let lower = entry.name.to_ascii_lowercase();

        if let Some(payload) = entry.data {
            if lower == "info.plist" || lower.ends_with(".app/info.plist") {
                if payload.starts_with(b"bplist00") {
                    if let Ok(strings) = parse_bplist00_strings(payload) {
                        for s in &strings {
                            collect_endpoints_from_text(s, &mut endpoints);
                        }
                        extract_bplist00_info_metadata(
                            payload,
                            &strings,
                            &mut bundle_id,
                            &mut url_schemes,
                            &mut ats_domains,
                        );
                    }
                } else if let Ok(plist_xml) = std::str::from_utf8(payload) {
                    if bundle_id.is_none() {
                        bundle_id = extract_plist_string_for_key(plist_xml, "CFBundleIdentifier");
                    }
                    for scheme in extract_plist_string_array_for_key(plist_xml, "CFBundleURLSchemes")
                    {
                        url_schemes.insert(scheme);
                    }
                    for domain in extract_plist_dict_keys_for_key(plist_xml, "NSExceptionDomains") {
                        ats_domains.insert(domain);
                    }
                    collect_endpoints_from_text(plist_xml, &mut endpoints);
                }
            } else if lower.ends_with(".plist") && payload.starts_with(b"bplist00") {
                if let Ok(strings) = parse_bplist00_strings(payload) {
                    for s in &strings {
                        collect_endpoints_from_text(s, &mut endpoints);
                    }
                }
            } else if is_scannable_text_entry(&lower) || lower.ends_with(".plist") {
                let text = String::from_utf8_lossy(payload);
                collect_endpoints_from_text(&text, &mut endpoints);
            }
        }
    }

    Ok(IosBundleReport {
        entries,
        bundle_id,
        url_schemes: url_schemes.into_iter().collect(),
        ats_domains: ats_domains.into_iter().collect(),
        endpoints: endpoints.into_iter().collect(),
    })
}

/// Parses a ZIP archive's EOCD, Central Directory, and Local File Headers in pure Rust.
///
/// STORED (method 0) entries yield their exact byte slice; compressed entries (e.g. DEFLATE)
/// still have their names listed while `data` is `None`.
fn parse_zip_entries<'a>(source_name: &str, bytes: &'a [u8]) -> Result<Vec<ZipEntry<'a>>, ToolError> {
    if bytes.len() < 22 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is too small to be a valid ZIP archive"),
        ));
    }

    // Search backwards for End of Central Directory (EOCD) signature within the last 64 KiB + 22 bytes.
    let min_eocd_pos = bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    let mut pos = bytes.len() - 22;
    loop {
        if read_u32_le(bytes, pos) == Some(SIG_EOCD) {
            eocd_pos = Some(pos);
            break;
        }
        if pos == min_eocd_pos {
            break;
        }
        pos -= 1;
    }

    let eocd = eocd_pos.ok_or_else(|| {
        ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is not a valid ZIP archive (missing EOCD signature)"),
        )
    })?;

    let entry_count = usize::from(read_u16_le(bytes, eocd + 10).unwrap_or(0));
    let cd_size = read_u32_le(bytes, eocd + 12).unwrap_or(0) as usize;
    let cd_offset = read_u32_le(bytes, eocd + 16).unwrap_or(0) as usize;

    let cd_end = cd_offset.saturating_add(cd_size);
    if cd_end > bytes.len() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' has truncated ZIP central directory"),
        ));
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut cursor = cd_offset;

    for _ in 0..entry_count {
        if cursor + 46 > cd_end || read_u32_le(bytes, cursor) != Some(SIG_CD_HEADER) {
            break;
        }
        let method = read_u16_le(bytes, cursor + 10).unwrap_or(0);
        let compressed_size = read_u32_le(bytes, cursor + 20).unwrap_or(0) as usize;
        let uncompressed_size = read_u32_le(bytes, cursor + 24).unwrap_or(0) as usize;
        let name_len = usize::from(read_u16_le(bytes, cursor + 28).unwrap_or(0));
        let extra_len = usize::from(read_u16_le(bytes, cursor + 30).unwrap_or(0));
        let comment_len = usize::from(read_u16_le(bytes, cursor + 32).unwrap_or(0));
        let local_offset = read_u32_le(bytes, cursor + 42).unwrap_or(0) as usize;

        let name_start = cursor + 46;
        let name_end = name_start.saturating_add(name_len);
        if name_end > cd_end {
            break;
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();

        let data = if method == 0 {
            extract_stored_local_data(bytes, local_offset, compressed_size.max(uncompressed_size))
        } else {
            None
        };

        entries.push(ZipEntry {
            name,
            compression_method: method,
            data,
        });

        cursor = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
    }

    // Keep compression_method read to document support cleanly.
    let _has_compressed = entries.iter().any(|e| e.compression_method != 0);

    Ok(entries)
}

fn extract_stored_local_data(bytes: &[u8], local_offset: usize, size: usize) -> Option<&[u8]> {
    if local_offset + 30 > bytes.len() || read_u32_le(bytes, local_offset) != Some(SIG_LOCAL_HEADER)
    {
        return None;
    }
    let name_len = usize::from(read_u16_le(bytes, local_offset + 26)?);
    let extra_len = usize::from(read_u16_le(bytes, local_offset + 28)?);
    let data_start = local_offset.checked_add(30)?.checked_add(name_len)?.checked_add(extra_len)?;
    let data_end = data_start.checked_add(size)?;
    bytes.get(data_start..data_end)
}

fn is_binary_axml(bytes: &[u8]) -> bool {
    // Android ResXMLTree header starts with type = 0x0003 (RES_XML_TYPE), header_size = 0x0008.
    read_u16_le(bytes, 0) == Some(0x0003) && read_u16_le(bytes, 2) == Some(0x0008)
}

/// Extracts strings from an Android binary AXML `ResStringPool` chunk (`0x0001`), supporting
/// both UTF-8 (`0x0100`) and UTF-16LE encodings.
fn extract_axml_strings(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut offset = 8usize; // Immediately after ResXMLTree 8-byte header

    while offset + 8 <= bytes.len() {
        let chunk_type = read_u16_le(bytes, offset).unwrap_or(0);
        let chunk_size = read_u32_le(bytes, offset + 4).unwrap_or(0) as usize;
        if chunk_size < 8 || offset + chunk_size > bytes.len() {
            break;
        }
        if chunk_type == 0x0001 && chunk_size >= 28 {
            // RES_STRING_POOL_TYPE
            let string_count = read_u32_le(bytes, offset + 8).unwrap_or(0) as usize;
            let flags = read_u32_le(bytes, offset + 16).unwrap_or(0);
            let strings_start = read_u32_le(bytes, offset + 20).unwrap_or(0) as usize;
            let is_utf8 = (flags & 0x0100) != 0;

            let offsets_base = offset + 28;
            let pool_base = offset + strings_start;
            let chunk_end = offset + chunk_size;

            for idx in 0..string_count {
                let Some(rel) = read_u32_le(bytes, offsets_base + idx * 4) else {
                    break;
                };
                let str_pos = pool_base + (rel as usize);
                if str_pos >= chunk_end {
                    continue;
                }
                if is_utf8 {
                    if let Some(s) = decode_axml_utf8(&bytes[str_pos..chunk_end]) {
                        out.push(s);
                    }
                } else if let Some(s) = decode_axml_utf16(&bytes[str_pos..chunk_end]) {
                    out.push(s);
                }
            }
            break;
        }
        offset += chunk_size;
    }

    out
}

fn decode_axml_utf8(slice: &[u8]) -> Option<String> {
    // First length = UTF-16 char count (1 or 2 bytes), second length = UTF-8 byte count (1 or 2 bytes)
    let mut i = 0;
    if *slice.get(i)? & 0x80 != 0 {
        i += 2;
    } else {
        i += 1;
    }
    let first = *slice.get(i)?;
    let byte_len = if first & 0x80 != 0 {
        let second = *slice.get(i + 1)?;
        i += 2;
        (((first & 0x7f) as usize) << 8) | (second as usize)
    } else {
        i += 1;
        first as usize
    };
    let raw = slice.get(i..i + byte_len)?;
    Some(String::from_utf8_lossy(raw).into_owned())
}

fn decode_axml_utf16(slice: &[u8]) -> Option<String> {
    let first = read_u16_le(slice, 0)?;
    let (char_len, start): (usize, usize) = if first & 0x8000 != 0 {
        let second = read_u16_le(slice, 2)?;
        ((((first & 0x7fff) as usize) << 16) | (second as usize), 4)
    } else {
        (first as usize, 2)
    };
    let byte_end = start.checked_add(char_len.checked_mul(2)?)?;
    let raw = slice.get(start..byte_end)?;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn is_scannable_text_entry(lower_name: &str) -> bool {
    lower_name.ends_with(".json")
        || lower_name.ends_with(".xml")
        || lower_name.ends_with(".txt")
        || lower_name.ends_with(".properties")
        || lower_name.ends_with(".js")
        || lower_name.ends_with(".proto")
        || lower_name.ends_with(".cfg")
        || lower_name.ends_with(".conf")
}

fn collect_endpoints_from_text(text: &str, out: &mut BTreeSet<String>) {
    if let Ok(re) = Regex::new(r#"https?://[A-Za-z0-9._-]+(?::[0-9]+)?(?:/[A-Za-z0-9_./{}$:-]*)?"#) {
        for m in re.find_iter(text) {
            let url_str = m.as_str().trim_end_matches(['.', ',', ';', ')', ']', '"', '\'']);
            // Filter out XML schema/namespace URIs that are not API endpoints
            if url_str.starts_with("http://schemas.android.com")
                || url_str.starts_with("http://www.apple.com/DTDs")
                || url_str.starts_with("http://www.w3.org")
            {
                continue;
            }
            out.insert(url_str.to_string());
        }
    }
    for route in extract_js_routes(text) {
        out.insert(route);
    }
}

fn extract_plist_string_for_key(xml: &str, key: &str) -> Option<String> {
    let pattern = format!(
        r"(?s)<key>\s*{}\s*</key>\s*<string>(.*?)</string>",
        regex::escape(key)
    );
    let re = Regex::new(&pattern).ok()?;
    let cap = re.captures(xml)?;
    let val = cap.get(1)?.as_str().trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_plist_string_array_for_key(xml: &str, key: &str) -> Vec<String> {
    let pattern = format!(
        r"(?s)<key>\s*{}\s*</key>\s*<array>(.*?)</array>",
        regex::escape(key)
    );
    let mut results = Vec::new();
    let Ok(re_arr) = Regex::new(&pattern) else {
        return results;
    };
    let Ok(re_str) = Regex::new(r"(?s)<string>(.*?)</string>") else {
        return results;
    };
    for cap in re_arr.captures_iter(xml) {
        if let Some(inner) = cap.get(1) {
            for scap in re_str.captures_iter(inner.as_str()) {
                if let Some(m) = scap.get(1) {
                    let s = m.as_str().trim();
                    if !s.is_empty() {
                        results.push(s.to_string());
                    }
                }
            }
        }
    }
    results
}

fn extract_plist_dict_keys_for_key(xml: &str, key: &str) -> Vec<String> {
    let marker = format!("<key>{key}</key>");
    let Some(pos) = xml.find(&marker) else {
        return Vec::new();
    };
    let rest = &xml[pos + marker.len()..];
    let Some(dict_start_rel) = rest.find("<dict>") else {
        return Vec::new();
    };
    let after_open = &rest[dict_start_rel + "<dict>".len()..];

    // Walk top-level <key>...</key> entries at nesting depth 0 inside this <dict>.
    let mut keys = Vec::new();
    let mut depth = 0usize;
    let mut i = 0usize;
    let bytes = after_open.as_bytes();

    while i < bytes.len() {
        if after_open[i..].starts_with("<dict>") {
            depth += 1;
            i += "<dict>".len();
        } else if after_open[i..].starts_with("</dict>") {
            if depth == 0 {
                break;
            }
            depth -= 1;
            i += "</dict>".len();
        } else if depth == 0 && after_open[i..].starts_with("<key>") {
            let kstart = i + "<key>".len();
            if let Some(kend_rel) = after_open[kstart..].find("</key>") {
                let domain = after_open[kstart..kstart + kend_rel].trim();
                if !domain.is_empty() {
                    keys.push(domain.to_string());
                }
                i = kstart + kend_rel + "</key>".len();
            } else {
                break;
            }
        } else {
            i += 1;
        }
    }

    keys
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_be_uint(bytes: &[u8], offset: usize, size: usize) -> Option<u64> {
    if size == 0 || size > 8 {
        return None;
    }
    let end = offset.checked_add(size)?;
    let slice = bytes.get(offset..end)?;
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}

#[derive(Debug, Clone, Copy)]
struct BplistTrailer {
    offset_int_size: usize,
    object_ref_size: usize,
    num_objects: usize,
    top_object: usize,
    offset_table_offset: usize,
}

fn parse_bplist00_trailer(bytes: &[u8]) -> Result<BplistTrailer, ToolError> {
    if bytes.len() < 40 || !bytes.starts_with(b"bplist00") {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "input is not a valid Apple binary plist (missing 'bplist00' header or 32-byte trailer)",
        ));
    }
    let trailer_start = bytes.len() - 32;
    let offset_int_size = usize::from(bytes[trailer_start + 6]);
    let object_ref_size = usize::from(bytes[trailer_start + 7]);

    if !matches!(offset_int_size, 1 | 2 | 4 | 8) || !matches!(object_ref_size, 1 | 2 | 4 | 8) {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "invalid bplist00 trailer: unsupported offset or reference integer width",
        ));
    }

    let num_objects = read_be_uint(bytes, trailer_start + 8, 8)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, "invalid bplist00 object count"))?;
    let top_object = read_be_uint(bytes, trailer_start + 16, 8)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, "invalid bplist00 top object index"))?;
    let offset_table_offset = read_be_uint(bytes, trailer_start + 24, 8)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, "invalid bplist00 offset table offset"))?;

    let table_len = num_objects
        .checked_mul(offset_int_size)
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, "bplist00 offset table size overflow"))?;
    let table_end = offset_table_offset
        .checked_add(table_len)
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, "bplist00 offset table end overflow"))?;

    if offset_table_offset < 8 || table_end > trailer_start {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "invalid bplist00 trailer: offset table falls outside payload bounds",
        ));
    }

    Ok(BplistTrailer {
        offset_int_size,
        object_ref_size,
        num_objects,
        top_object,
        offset_table_offset,
    })
}

fn bplist00_object_offset(bytes: &[u8], trailer: BplistTrailer, index: usize) -> Option<usize> {
    if index >= trailer.num_objects {
        return None;
    }
    let pos = trailer
        .offset_table_offset
        .checked_add(index.checked_mul(trailer.offset_int_size)?)?;
    let off = usize::try_from(read_be_uint(bytes, pos, trailer.offset_int_size)?).ok()?;
    if off >= 8 && off < trailer.offset_table_offset {
        Some(off)
    } else {
        None
    }
}

fn parse_bplist00_count(bytes: &[u8], obj_off: usize, limit: usize) -> Option<(usize, usize)> {
    let marker = *bytes.get(obj_off)?;
    let low = marker & 0x0f;
    if low < 0x0f {
        Some((usize::from(low), obj_off.checked_add(1)?))
    } else {
        let int_marker_pos = obj_off.checked_add(1)?;
        if int_marker_pos >= limit {
            return None;
        }
        let int_marker = *bytes.get(int_marker_pos)?;
        if (int_marker >> 4) != 0x1 {
            return None;
        }
        let exp = int_marker & 0x0f;
        if exp > 3 {
            return None;
        }
        let int_size = 1usize << exp;
        let int_start = int_marker_pos.checked_add(1)?;
        let data_start = int_start.checked_add(int_size)?;
        if data_start > limit {
            return None;
        }
        let count = usize::try_from(read_be_uint(bytes, int_start, int_size)?).ok()?;
        Some((count, data_start))
    }
}

fn decode_bplist00_string_at(bytes: &[u8], obj_off: usize, limit: usize) -> Option<String> {
    let marker = *bytes.get(obj_off)?;
    match marker >> 4 {
        0x5 => {
            let (len, start) = parse_bplist00_count(bytes, obj_off, limit)?;
            let end = start.checked_add(len)?;
            if end > limit {
                return None;
            }
            Some(String::from_utf8_lossy(&bytes[start..end]).into_owned())
        }
        0x6 => {
            let (char_count, start) = parse_bplist00_count(bytes, obj_off, limit)?;
            let byte_len = char_count.checked_mul(2)?;
            let end = start.checked_add(byte_len)?;
            if end > limit {
                return None;
            }
            let units: Vec<u16> = bytes[start..end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| u16::from_be_bytes(pair))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
        _ => None,
    }
}

/// Parses an Apple binary property list (`bplist00`) in pure Rust, decoding its 32-byte trailer,
/// offset table, and all ASCII (`0x5*`) and UTF-16BE (`0x6*`) string objects without `plutil`.
pub fn parse_bplist00_strings(bytes: &[u8]) -> Result<Vec<String>, ToolError> {
    let trailer = parse_bplist00_trailer(bytes)?;
    let mut strings = Vec::new();
    for idx in 0..trailer.num_objects {
        if let Some(obj_off) = bplist00_object_offset(bytes, trailer, idx)
            && let Some(decoded) = decode_bplist00_string_at(bytes, obj_off, trailer.offset_table_offset)
        {
            strings.push(decoded);
        }
    }
    Ok(strings)
}

fn read_bplist00_dict_pairs(
    bytes: &[u8],
    trailer: BplistTrailer,
    obj_idx: usize,
) -> Option<Vec<(usize, usize)>> {
    let obj_off = bplist00_object_offset(bytes, trailer, obj_idx)?;
    let marker = *bytes.get(obj_off)?;
    if (marker >> 4) != 0xd {
        return None;
    }
    let (count, start) = parse_bplist00_count(bytes, obj_off, trailer.offset_table_offset)?;
    let refs_len = count.checked_mul(trailer.object_ref_size)?;
    let vals_start = start.checked_add(refs_len)?;
    let end = vals_start.checked_add(refs_len)?;
    if end > trailer.offset_table_offset {
        return None;
    }
    let mut pairs = Vec::with_capacity(count);
    for i in 0..count {
        let k_pos = start + i * trailer.object_ref_size;
        let v_pos = vals_start + i * trailer.object_ref_size;
        let k_ref = usize::try_from(read_be_uint(bytes, k_pos, trailer.object_ref_size)?).ok()?;
        let v_ref = usize::try_from(read_be_uint(bytes, v_pos, trailer.object_ref_size)?).ok()?;
        pairs.push((k_ref, v_ref));
    }
    Some(pairs)
}

fn read_bplist00_array_refs(
    bytes: &[u8],
    trailer: BplistTrailer,
    obj_idx: usize,
) -> Option<Vec<usize>> {
    let obj_off = bplist00_object_offset(bytes, trailer, obj_idx)?;
    let marker = *bytes.get(obj_off)?;
    if (marker >> 4) != 0xa {
        return None;
    }
    let (count, start) = parse_bplist00_count(bytes, obj_off, trailer.offset_table_offset)?;
    let refs_len = count.checked_mul(trailer.object_ref_size)?;
    if start.checked_add(refs_len)? > trailer.offset_table_offset {
        return None;
    }
    let mut refs = Vec::with_capacity(count);
    for i in 0..count {
        let pos = start + i * trailer.object_ref_size;
        let r = usize::try_from(read_be_uint(bytes, pos, trailer.object_ref_size)?).ok()?;
        refs.push(r);
    }
    Some(refs)
}

fn bplist00_string_by_index(bytes: &[u8], trailer: BplistTrailer, obj_idx: usize) -> Option<String> {
    let obj_off = bplist00_object_offset(bytes, trailer, obj_idx)?;
    decode_bplist00_string_at(bytes, obj_off, trailer.offset_table_offset)
}

fn extract_bplist00_info_metadata(
    bytes: &[u8],
    strings: &[String],
    bundle_id: &mut Option<String>,
    url_schemes: &mut BTreeSet<String>,
    ats_domains: &mut BTreeSet<String>,
) {
    if let Ok(trailer) = parse_bplist00_trailer(bytes)
        && let Some(root_pairs) = read_bplist00_dict_pairs(bytes, trailer, trailer.top_object)
    {
        for (k_ref, v_ref) in root_pairs {
            let Some(key) = bplist00_string_by_index(bytes, trailer, k_ref) else {
                continue;
            };
            if key == "CFBundleIdentifier" && bundle_id.is_none() {
                if let Some(val) = bplist00_string_by_index(bytes, trailer, v_ref)
                    && !val.is_empty()
                {
                    *bundle_id = Some(val);
                }
            } else if key == "CFBundleURLTypes" {
                if let Some(type_refs) = read_bplist00_array_refs(bytes, trailer, v_ref) {
                    for type_ref in type_refs {
                        if let Some(type_pairs) = read_bplist00_dict_pairs(bytes, trailer, type_ref)
                        {
                            for (tk, tv) in type_pairs {
                                if bplist00_string_by_index(bytes, trailer, tk).as_deref()
                                    == Some("CFBundleURLSchemes")
                                    && let Some(scheme_refs) =
                                        read_bplist00_array_refs(bytes, trailer, tv)
                                {
                                    for sref in scheme_refs {
                                        if let Some(s) =
                                            bplist00_string_by_index(bytes, trailer, sref)
                                            && !s.is_empty()
                                        {
                                            url_schemes.insert(s);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else if key == "NSAppTransportSecurity"
                && let Some(ats_pairs) = read_bplist00_dict_pairs(bytes, trailer, v_ref)
            {
                for (ak, av) in ats_pairs {
                    if bplist00_string_by_index(bytes, trailer, ak).as_deref()
                        == Some("NSExceptionDomains")
                        && let Some(domain_pairs) = read_bplist00_dict_pairs(bytes, trailer, av)
                    {
                        for (dk, _) in domain_pairs {
                            if let Some(domain) = bplist00_string_by_index(bytes, trailer, dk)
                                && !domain.is_empty()
                            {
                                ats_domains.insert(domain);
                            }
                        }
                    }
                }
            }
        }
    }

    // Fallback when a minimal bplist00 stores key/value strings without a root dictionary.
    if bundle_id.is_none() {
        for pair in strings.windows(2) {
            if pair[0] == "CFBundleIdentifier" && !pair[1].is_empty() {
                *bundle_id = Some(pair[1].clone());
                break;
            }
        }
    }
}

fn is_executable_on_path(binary: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(binary).is_file())
}

/// Plans an authorized Android debug-build traffic capture using `adb reverse`.
///
/// Strictly enforces `AuthorizedDeep` policy and refuses SSL-pinning bypass or root evasion.
pub fn plan_adb_debug_capture(
    device_serial: Option<&str>,
    listen_port: u16,
    policy: PolicyMode,
) -> Result<DeviceCapturePlan, ToolError> {
    if policy == PolicyMode::CleanRoom {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            "ADB debug capture planning is refused in clean-room mode",
        )
        .with_hint(
            "Only capture traffic from Android debug builds you own or are authorized to inspect; pass --policy authorized-deep",
        ));
    }

    let adb_prefix = match device_serial.map(str::trim).filter(|s| !s.is_empty()) {
        Some(serial) => format!("adb -s {serial}"),
        None => "adb".to_string(),
    };

    Ok(DeviceCapturePlan {
        platform: "android".to_string(),
        tool: "adb".to_string(),
        available: is_executable_on_path("adb"),
        commands: vec![
            format!("{adb_prefix} devices"),
            format!("{adb_prefix} reverse tcp:{listen_port} tcp:{listen_port}"),
            format!("{adb_prefix} shell settings put global http_proxy 127.0.0.1:{listen_port}"),
            format!("{adb_prefix} reverse --remove tcp:{listen_port}"),
        ],
        policy_notes: vec![
            "Debug builds only: configure <debug-overrides> in res/xml/network_security_config.xml to trust user-installed dev CAs.".to_string(),
            "Refused: SSL-pinning bypass, Frida/Xposed runtime hooking, binary patching, and root or Play Integrity evasion are strictly prohibited.".to_string(),
            "Authorized-Deep policy active: capture traffic only from apps and devices you own or have explicit authorization to inspect.".to_string(),
        ],
    })
}

/// Plans an authorized iOS Simulator dev-CA proxy capture using `xcrun simctl`.
///
/// Strictly enforces `AuthorizedDeep` policy and refuses App Attest spoofing or jailbreak techniques.
pub fn plan_ios_simctl_capture(
    udid: Option<&str>,
    listen_port: u16,
    policy: PolicyMode,
) -> Result<DeviceCapturePlan, ToolError> {
    if policy == PolicyMode::CleanRoom {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            "iOS Simulator capture planning is refused in clean-room mode",
        )
        .with_hint(
            "Only capture traffic from iOS Simulator builds you own or are authorized to inspect; pass --policy authorized-deep",
        ));
    }

    let target = udid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("booted");

    Ok(DeviceCapturePlan {
        platform: "ios".to_string(),
        tool: "xcrun".to_string(),
        available: is_executable_on_path("xcrun"),
        commands: vec![
            "xcrun simctl list devices booted".to_string(),
            format!("xcrun simctl keychain {target} add-root-cert /path/to/dev-proxy-ca.pem"),
            format!("networksetup -setwebproxy Wi-Fi 127.0.0.1 {listen_port}"),
            format!("networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 {listen_port}"),
        ],
        policy_notes: vec![
            "Install the local development proxy CA into the iOS Simulator keychain for authorized debug/staging builds only.".to_string(),
            "Refused: App Attest / DeviceCheck spoofing, SSL-pinning bypass, and jailbreak or runtime-hooking techniques are strictly prohibited.".to_string(),
            "Authorized-Deep policy active: capture traffic only from iOS apps you own or have explicit authorization to inspect.".to_string(),
        ],
    })
}
