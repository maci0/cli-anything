use crate::proxy::{decode_wire_body, decompress_body, detect_content_encoding};
use crate::redact::Redactor;
use crate::stream::parse_sse_frames;
use cli_anything_evidence::{ErrorKind, EvidenceId, ToolError};
use cli_anything_ir::{
    OrderedHeader, TransportProtocol, WireExchange, WireRequest, WireResponse,
};
use std::collections::BTreeMap;

const PCAP_MAGIC_BE: u32 = 0xa1b2_c3d4;
const PCAP_MAGIC_LE: u32 = 0xd4c3_b2a1;
const PCAP_MAGIC_NS_BE: u32 = 0xa1b2_3c4d;
const PCAP_MAGIC_NS_LE: u32 = 0x4d3c_b2a1;
const PCAPNG_SHB_TYPE: u32 = 0x0a0d_0d0a;
const PCAPNG_IDB_TYPE: u32 = 0x0000_0001;
const PCAPNG_EPB_TYPE: u32 = 0x0000_0006;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TcpFlowKey {
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
}

impl TcpFlowKey {
    fn reverse(self) -> Self {
        Self {
            src_ip: self.dst_ip,
            src_port: self.dst_port,
            dst_ip: self.src_ip,
            dst_port: self.src_port,
        }
    }
}

#[derive(Debug, Clone)]
struct CapturedFrame {
    link_type: u32,
    data: Vec<u8>,
}

/// Parses classic PCAP (`0xa1b2c3d4` / `0xd4c3b2a1`, both endiannesses) or PCAPNG
/// (`0x0a0d0d0a` Section Header + Interface Description + Enhanced Packet Block) bytes,
/// dissecting Ethernet/Loopback -> IPv4 -> TCP payloads and reassembling HTTP/1.1
/// request/response pairs into scrubbed [`WireExchange`] records.
pub fn parse_pcap_bytes(source_name: &str, data: &[u8]) -> Result<Vec<WireExchange>, ToolError> {
    if data.len() < 4 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("PCAP input '{source_name}' is too short ({} bytes)", data.len()),
        ));
    }

    let magic_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let frames = if magic_be == PCAPNG_SHB_TYPE {
        parse_pcapng_frames(data)?
    } else if matches!(
        magic_be,
        PCAP_MAGIC_BE | PCAP_MAGIC_LE | PCAP_MAGIC_NS_BE | PCAP_MAGIC_NS_LE
    ) {
        parse_classic_pcap_frames(data, magic_be)?
    } else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("unrecognized PCAP/PCAPNG magic 0x{magic_be:08x} in '{source_name}'"),
        ));
    };

    // Reassemble TCP payloads per directional 4-tuple, preserving sequence order.
    let mut segments_by_flow: BTreeMap<TcpFlowKey, Vec<(u32, usize, Vec<u8>)>> = BTreeMap::new();
    for (pkt_idx, frame) in frames.iter().enumerate() {
        if let Some((key, seq, payload)) = extract_ipv4_tcp_payload(frame.link_type, &frame.data)
            && !payload.is_empty()
        {
            segments_by_flow
                .entry(key)
                .or_default()
                .push((seq, pkt_idx, payload.to_vec()));
        }
    }

    let mut streams: BTreeMap<TcpFlowKey, Vec<u8>> = BTreeMap::new();
    for (key, mut segs) in segments_by_flow {
        segs.sort_by_key(|(seq, idx, _)| (*seq, *idx));
        let mut combined = Vec::new();
        for (_, _, payload) in segs {
            combined.extend_from_slice(&payload);
        }
        streams.insert(key, combined);
    }

    let mut exchanges = Vec::new();
    let mut redactor = Redactor::new();

    for (flow_key, req_stream) in &streams {
        if !looks_like_http_request(req_stream) {
            continue;
        }
        let resp_stream = streams
            .get(&flow_key.reverse())
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let parsed_reqs = parse_http1_requests_from_stream(req_stream);
        let parsed_resps = parse_http1_responses_from_stream(resp_stream);

        for (idx, req) in parsed_reqs.into_iter().enumerate() {
            let resp = parsed_resps.get(idx).cloned().unwrap_or_else(|| {
                WireResponse {
                    status: 0,
                    protocol: TransportProtocol::Http11,
                    headers: Vec::new(),
                    content_encoding: cli_anything_ir::ContentEncoding::Identity,
                    body: cli_anything_ir::WireBody::Empty,
                    stream_frames: Vec::new(),
                }
            });

            let dst_host = format!(
                "{}.{}.{}.{}:{}",
                flow_key.dst_ip[0],
                flow_key.dst_ip[1],
                flow_key.dst_ip[2],
                flow_key.dst_ip[3],
                flow_key.dst_port
            );
            let host = req
                .header_ci("host")
                .map(ToString::to_string)
                .unwrap_or(dst_host);
            let full_url = if req.url.starts_with("http://") || req.url.starts_with("https://") {
                req.url.clone()
            } else {
                format!("http://{host}{}", req.url)
            };

            let seq_num = exchanges.len() + 1;
            let locator = format!("{source_name}#exchange[{seq_num}]");
            let evidence_id = EvidenceId::from_material(
                "pcap_capture",
                &locator,
                format!("{} {full_url}", req.method).as_bytes(),
            );

            let mut ex = WireExchange {
                id: format!("pcap_{seq_num:04}"),
                evidence_id: Some(evidence_id),
                captured_at: None,
                request: WireRequest {
                    url: full_url,
                    ..req
                },
                response: resp,
                redactions: Vec::new(),
                volatile_pointers: Vec::new(),
            };
            redactor.scrub_exchange(&mut ex);
            exchanges.push(ex);
        }
    }

    Ok(exchanges)
}

/// Builds a valid classic little-endian PCAP (`0xd4c3b2a1`, Ethernet linktype 1) containing
/// an IPv4/TCP HTTP request packet followed by an IPv4/TCP HTTP response packet.
pub fn build_synthetic_pcap_for_http(req: &[u8], resp: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // Classic PCAP little-endian global header (24 bytes):
    // magic 0xa1b2c3d4 stored as LE bytes d4 c3 b2 a1.
    out.extend_from_slice(&PCAP_MAGIC_BE.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes()); // major
    out.extend_from_slice(&4u16.to_le_bytes()); // minor
    out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&1u32.to_le_bytes()); // Ethernet

    let req_pkt = build_eth_ipv4_tcp_packet([10, 0, 0, 1], 50000, [10, 0, 0, 2], 80, 1, req);
    let resp_pkt = build_eth_ipv4_tcp_packet([10, 0, 0, 2], 80, [10, 0, 0, 1], 50000, 1, resp);

    for (idx, pkt) in [req_pkt, resp_pkt].iter().enumerate() {
        let len = pkt.len() as u32;
        out.extend_from_slice(&(1_700_000_000u32 + idx as u32).to_le_bytes()); // ts_sec
        out.extend_from_slice(&0u32.to_le_bytes()); // ts_usec
        out.extend_from_slice(&len.to_le_bytes()); // incl_len
        out.extend_from_slice(&len.to_le_bytes()); // orig_len
        out.extend_from_slice(pkt);
    }

    out
}

fn build_eth_ipv4_tcp_packet(
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(14 + 20 + 20 + payload.len());
    // Ethernet header (14 bytes): dst MAC (6), src MAC (6), EtherType IPv4 (0x0800)
    pkt.extend_from_slice(&[0u8; 12]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());

    // IPv4 header (20 bytes)
    let total_len = (20 + 20 + payload.len()) as u16;
    pkt.push(0x45); // version 4, IHL 5 (20 bytes)
    pkt.push(0x00); // DSCP/ECN
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // identification
    pkt.extend_from_slice(&0u16.to_be_bytes()); // flags/frag
    pkt.push(64); // TTL
    pkt.push(6); // protocol = TCP
    pkt.extend_from_slice(&0u16.to_be_bytes()); // header checksum (ignored by parser)
    pkt.extend_from_slice(&src_ip);
    pkt.extend_from_slice(&dst_ip);

    // TCP header (20 bytes)
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes()); // ack
    pkt.push(0x50); // data offset = 5 (20 bytes)
    pkt.push(0x18); // PSH + ACK
    pkt.extend_from_slice(&65535u16.to_be_bytes()); // window
    pkt.extend_from_slice(&0u16.to_be_bytes()); // checksum
    pkt.extend_from_slice(&0u16.to_be_bytes()); // urgent

    pkt.extend_from_slice(payload);
    pkt
}

fn parse_classic_pcap_frames(data: &[u8], magic_be: u32) -> Result<Vec<CapturedFrame>, ToolError> {
    if data.len() < 24 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "truncated classic PCAP global header",
        ));
    }
    let big_endian = matches!(magic_be, PCAP_MAGIC_BE | PCAP_MAGIC_NS_BE);
    let link_type = read_u32(&data[20..24], big_endian);

    let mut pos = 24usize;
    let mut frames = Vec::new();
    while pos + 16 <= data.len() {
        let incl_len = read_u32(&data[pos + 8..pos + 12], big_endian) as usize;
        pos += 16;
        let end = pos.checked_add(incl_len).ok_or_else(|| {
            ToolError::new(ErrorKind::Usage, "PCAP packet length overflow")
        })?;
        if end > data.len() {
            return Err(ToolError::new(
                ErrorKind::Usage,
                "truncated classic PCAP packet data",
            ));
        }
        frames.push(CapturedFrame {
            link_type,
            data: data[pos..end].to_vec(),
        });
        pos = end;
    }

    Ok(frames)
}

fn parse_pcapng_frames(data: &[u8]) -> Result<Vec<CapturedFrame>, ToolError> {
    let mut pos = 0usize;
    let mut big_endian = false;
    let mut interface_link_types: Vec<u32> = Vec::new();
    let mut frames = Vec::new();

    while pos + 12 <= data.len() {
        let raw_type_be = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let block_type = if raw_type_be == PCAPNG_SHB_TYPE {
            if pos + 12 > data.len() {
                return Err(ToolError::new(
                    ErrorKind::Usage,
                    "truncated PCAPNG section header block",
                ));
            }
            let bom_be = u32::from_be_bytes([
                data[pos + 8],
                data[pos + 9],
                data[pos + 10],
                data[pos + 11],
            ]);
            big_endian = bom_be == 0x1a2b_3c4d;
            interface_link_types.clear();
            PCAPNG_SHB_TYPE
        } else {
            read_u32(&data[pos..pos + 4], big_endian)
        };

        let block_len = read_u32(&data[pos + 4..pos + 8], big_endian) as usize;
        if block_len < 12 {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("invalid PCAPNG block length: {block_len}"),
            ));
        }
        let end = pos.checked_add(block_len).ok_or_else(|| {
            ToolError::new(ErrorKind::Usage, "PCAPNG block length overflow")
        })?;
        if end > data.len() {
            return Err(ToolError::new(
                ErrorKind::Usage,
                "truncated PCAPNG block",
            ));
        }

        match block_type {
            PCAPNG_IDB_TYPE if block_len >= 20 => {
                let link_type = u32::from(read_u16(&data[pos + 8..pos + 10], big_endian));
                interface_link_types.push(link_type);
            }
            PCAPNG_EPB_TYPE if block_len >= 32 => {
                let iface_id = read_u32(&data[pos + 8..pos + 12], big_endian) as usize;
                let cap_len = read_u32(&data[pos + 20..pos + 24], big_endian) as usize;
                let pkt_start = pos + 28;
                let pkt_end = pkt_start.checked_add(cap_len).ok_or_else(|| {
                    ToolError::new(ErrorKind::Usage, "PCAPNG EPB packet length overflow")
                })?;
                if pkt_end <= end - 4 {
                    let link_type = interface_link_types.get(iface_id).copied().unwrap_or(1);
                    frames.push(CapturedFrame {
                        link_type,
                        data: data[pkt_start..pkt_end].to_vec(),
                    });
                }
            }
            _ => {}
        }

        pos = end;
    }

    Ok(frames)
}

fn extract_ipv4_tcp_payload(link_type: u32, frame: &[u8]) -> Option<(TcpFlowKey, u32, &[u8])> {
    let ip_offset = match link_type {
        // Ethernet
        1 => {
            if frame.len() < 14 {
                return None;
            }
            let ether_type = u16::from_be_bytes([frame[12], frame[13]]);
            if ether_type == 0x0800 {
                14
            } else if ether_type == 0x8100 && frame.len() >= 18 {
                let inner = u16::from_be_bytes([frame[16], frame[17]]);
                if inner == 0x0800 { 18 } else { return None }
            } else {
                return None;
            }
        }
        // BSD Loopback / Null
        0 | 108 => {
            if frame.len() < 4 {
                return None;
            }
            let family_le = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
            let family_be = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
            if family_le == 2 || family_be == 2 {
                4
            } else {
                return None;
            }
        }
        // Raw IP
        12 | 101 => 0,
        // Linux cooked capture SLL
        113 => {
            if frame.len() < 16 {
                return None;
            }
            let proto = u16::from_be_bytes([frame[14], frame[15]]);
            if proto == 0x0800 { 16 } else { return None }
        }
        _ => return None,
    };

    let ip = frame.get(ip_offset..)?;
    if ip.len() < 20 {
        return None;
    }
    if (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < 20 || ip.len() < ihl {
        return None;
    }
    // Protocol 6 = TCP
    if ip[9] != 6 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]])).min(ip.len());
    if total_len < ihl + 20 {
        return None;
    }
    let src_ip = [ip[12], ip[13], ip[14], ip[15]];
    let dst_ip = [ip[16], ip[17], ip[18], ip[19]];

    let tcp = &ip[ihl..total_len];
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let tcp_header_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_header_len < 20 || tcp.len() < tcp_header_len {
        return None;
    }
    let payload = &tcp[tcp_header_len..];
    Some((
        TcpFlowKey {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        },
        seq,
        payload,
    ))
}

fn looks_like_http_request(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"PATCH ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
    ];
    METHODS.iter().any(|m| buf.starts_with(m))
}

fn parse_http1_requests_from_stream(stream: &[u8]) -> Vec<WireRequest> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < stream.len() {
        let Some(head_end_rel) = find_crlf_crlf(&stream[pos..]) else {
            break;
        };
        let head_bytes = &stream[pos..pos + head_end_rel];
        let body_start = pos + head_end_rel + 4;
        let head_str = String::from_utf8_lossy(head_bytes);
        let mut lines = head_str.split("\r\n");
        let Some(request_line) = lines.next() else {
            break;
        };
        let parts: Vec<&str> = request_line.split_whitespace().collect();
        if parts.len() < 2 {
            break;
        }
        let method = parts[0].to_ascii_uppercase();
        let target = parts[1].to_string();

        let (headers, content_len, is_chunked) = parse_header_lines(lines);
        let (body_bytes, next_pos) = extract_http_body(stream, body_start, content_len, is_chunked);
        pos = next_pos;

        let encoding = detect_content_encoding(&headers);
        let decoded = decompress_body(&body_bytes, encoding);
        let ct = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.as_str());
        let body = decode_wire_body(&decoded, ct);

        out.push(WireRequest {
            method,
            url: target,
            protocol: TransportProtocol::Http11,
            headers,
            content_encoding: encoding,
            body,
        });
    }

    out
}

fn parse_http1_responses_from_stream(stream: &[u8]) -> Vec<WireResponse> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < stream.len() {
        let Some(head_end_rel) = find_crlf_crlf(&stream[pos..]) else {
            break;
        };
        let head_bytes = &stream[pos..pos + head_end_rel];
        let body_start = pos + head_end_rel + 4;
        let head_str = String::from_utf8_lossy(head_bytes);
        let mut lines = head_str.split("\r\n");
        let Some(status_line) = lines.next() else {
            break;
        };
        let mut parts = status_line.splitn(3, ' ');
        let _ver = parts.next();
        let Some(status) = parts.next().and_then(|s| s.parse::<u16>().ok()) else {
            break;
        };

        let (headers, content_len, is_chunked) = parse_header_lines(lines);
        let (body_bytes, next_pos) = extract_http_body(stream, body_start, content_len, is_chunked);
        pos = next_pos;

        let encoding = detect_content_encoding(&headers);
        let decoded = decompress_body(&body_bytes, encoding);
        let ct = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.as_str());
        let body = decode_wire_body(&decoded, ct);
        let stream_frames = if ct
            .map(|c| c.to_ascii_lowercase().contains("text/event-stream"))
            .unwrap_or(false)
        {
            parse_sse_frames(&String::from_utf8_lossy(&decoded))
        } else {
            Vec::new()
        };

        out.push(WireResponse {
            status,
            protocol: TransportProtocol::Http11,
            headers,
            content_encoding: encoding,
            body,
            stream_frames,
        });
    }

    out
}

fn parse_header_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> (Vec<OrderedHeader>, Option<usize>, bool) {
    let mut headers = Vec::new();
    let mut content_len = None;
    let mut is_chunked = false;

    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let trimmed = val.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_len = trimmed.parse::<usize>().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && trimmed.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push(OrderedHeader::new(name.to_string(), trimmed));
        }
    }

    (headers, content_len, is_chunked)
}

fn extract_http_body(
    stream: &[u8],
    body_start: usize,
    content_len: Option<usize>,
    is_chunked: bool,
) -> (Vec<u8>, usize) {
    if is_chunked {
        let mut out = Vec::new();
        let mut p = body_start;
        while p < stream.len() {
            let Some(rel_crlf) = find_crlf(&stream[p..]) else {
                break;
            };
            let size_str = String::from_utf8_lossy(&stream[p..p + rel_crlf]);
            let hex = size_str.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex, 16).unwrap_or(0);
            p += rel_crlf + 2;
            if chunk_len == 0 {
                p = (p + 2).min(stream.len());
                break;
            }
            let end = p.saturating_add(chunk_len).min(stream.len());
            out.extend_from_slice(&stream[p..end]);
            p = (end + 2).min(stream.len());
        }
        (out, p)
    } else if let Some(len) = content_len {
        let end = body_start.saturating_add(len).min(stream.len());
        (stream[body_start..end].to_vec(), end)
    } else {
        (stream[body_start..].to_vec(), stream.len())
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn read_u32(slice: &[u8], big_endian: bool) -> u32 {
    let arr = [slice[0], slice[1], slice[2], slice[3]];
    if big_endian {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    }
}

fn read_u16(slice: &[u8], big_endian: bool) -> u16 {
    let arr = [slice[0], slice[1]];
    if big_endian {
        u16::from_be_bytes(arr)
    } else {
        u16::from_le_bytes(arr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::scan_for_unredacted_secrets;

    #[test]
    fn classic_pcap_round_trip_parses_and_scrubs_http_exchange() {
        let req = b"POST /v1/todos HTTP/1.1\r\n\
                    Host: api.example.com\r\n\
                    Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzIifQ.sig987654\r\n\
                    Content-Type: application/json\r\n\
                    Content-Length: 18\r\n\
                    \r\n\
                    {\"title\":\"ship\"}  ";
        let resp = b"HTTP/1.1 201 Created\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: 13\r\n\
                     \r\n\
                     {\"id\":\"t_42\"}";

        let pcap = build_synthetic_pcap_for_http(req, resp);
        let exchanges = parse_pcap_bytes("synthetic.pcap", &pcap).unwrap();
        assert_eq!(exchanges.len(), 1);
        let ex = &exchanges[0];
        assert_eq!(ex.request.method, "POST");
        assert_eq!(ex.request.url, "http://api.example.com/v1/todos");
        assert_eq!(ex.response.status, 201);
        assert_eq!(
            ex.request.header_ci("authorization"),
            Some("Bearer <REDACTED:BEARER:1>")
        );
        let json = serde_json::to_string(&exchanges).unwrap();
        assert!(scan_for_unredacted_secrets(&json).is_empty());
    }

    #[test]
    fn pcapng_shb_idb_epb_parses_http_exchange() {
        let req = b"GET /v1/health HTTP/1.1\r\nHost: svc.local\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";

        let req_pkt = build_eth_ipv4_tcp_packet([10, 0, 0, 1], 40000, [10, 0, 0, 2], 8080, 10, req);
        let resp_pkt = build_eth_ipv4_tcp_packet([10, 0, 0, 2], 8080, [10, 0, 0, 1], 40000, 20, resp);

        let mut ng = Vec::new();
        // Section Header Block (28 bytes, LE)
        ng.extend_from_slice(&PCAPNG_SHB_TYPE.to_le_bytes());
        ng.extend_from_slice(&28u32.to_le_bytes());
        ng.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        ng.extend_from_slice(&1u16.to_le_bytes());
        ng.extend_from_slice(&0u16.to_le_bytes());
        ng.extend_from_slice(&(-1i64).to_le_bytes());
        ng.extend_from_slice(&28u32.to_le_bytes());

        // Interface Description Block (20 bytes, Ethernet = 1)
        ng.extend_from_slice(&PCAPNG_IDB_TYPE.to_le_bytes());
        ng.extend_from_slice(&20u32.to_le_bytes());
        ng.extend_from_slice(&1u16.to_le_bytes()); // linktype = Ethernet
        ng.extend_from_slice(&0u16.to_le_bytes()); // reserved
        ng.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
        ng.extend_from_slice(&20u32.to_le_bytes());

        // Enhanced Packet Blocks
        for pkt in [req_pkt, resp_pkt] {
            let pad = (4 - (pkt.len() % 4)) % 4;
            let block_len = (32 + pkt.len() + pad) as u32;
            ng.extend_from_slice(&PCAPNG_EPB_TYPE.to_le_bytes());
            ng.extend_from_slice(&block_len.to_le_bytes());
            ng.extend_from_slice(&0u32.to_le_bytes()); // interface_id
            ng.extend_from_slice(&0u32.to_le_bytes()); // ts_high
            ng.extend_from_slice(&0u32.to_le_bytes()); // ts_low
            ng.extend_from_slice(&(pkt.len() as u32).to_le_bytes()); // cap_len
            ng.extend_from_slice(&(pkt.len() as u32).to_le_bytes()); // orig_len
            ng.extend_from_slice(&pkt);
            ng.resize(ng.len() + pad, 0);
            ng.extend_from_slice(&block_len.to_le_bytes());
        }

        let exchanges = parse_pcap_bytes("sample.pcapng", &ng).unwrap();
        assert_eq!(exchanges.len(), 1);
        assert_eq!(exchanges[0].request.method, "GET");
        assert_eq!(exchanges[0].request.url, "http://svc.local/v1/health");
        assert_eq!(exchanges[0].response.status, 200);
    }
}
