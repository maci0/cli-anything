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
                if let Ok(plist_xml) = std::str::from_utf8(payload) {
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
