use crate::cassette::{CassetteCaseMeta, CassetteLockfile, save_cassette_jsonl};
use crate::diff::{NormalizerConfig, diff_exchanges};
use crate::redact::scan_for_unredacted_secrets;
use cli_anything_ir::{
    ContentEncoding, OrderedHeader, TransportProtocol, WireBody, WireExchange, WireRequest,
    WireResponse,
};
use serde::{Deserialize, Serialize};

/// Result of a single planted-mutation verification check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationCheck {
    pub id: String,
    pub fault: String,
    pub caught: bool,
    pub detail: String,
}

/// Summary of `cli-anything selftest` proving gates reject broken artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelftestReport {
    pub passed: bool,
    pub caught_count: usize,
    pub total_count: usize,
    pub checks: Vec<MutationCheck>,
}

/// Plants deterministic wire/cassette/secret faults and proves the wire verifier rejects all of them.
pub fn run_wire_selftest() -> SelftestReport {
    let baseline = sample_exchange();
    let cfg = NormalizerConfig::default();
    let mut checks = Vec::new();

    // Mutation 1: Drop a required header
    let mut m1 = baseline.clone();
    m1.request.headers.retain(|h| !h.name.eq_ignore_ascii_case("x-client-version"));
    let r1 = diff_exchanges(std::slice::from_ref(&baseline), &[m1], &cfg);
    checks.push(MutationCheck {
        id: "MUT001".to_string(),
        fault: "drop required wire header X-Client-Version".to_string(),
        caught: !r1.matched,
        detail: format!("findings={}", r1.findings.len()),
    });

    // Mutation 2: Reorder query parameters
    let mut m2 = baseline.clone();
    m2.request.url = "https://api.example.com/v1/todos?cursor=c1&limit=10".to_string();
    let r2 = diff_exchanges(std::slice::from_ref(&baseline), &[m2], &cfg);
    checks.push(MutationCheck {
        id: "MUT002".to_string(),
        fault: "reorder query parameters".to_string(),
        caught: !r2.matched,
        detail: format!("findings={}", r2.findings.len()),
    });

    // Mutation 3: Swap ordered wire headers
    let mut m3 = baseline.clone();
    m3.request.headers.swap(0, 1);
    let r3 = diff_exchanges(std::slice::from_ref(&baseline), &[m3], &cfg);
    checks.push(MutationCheck {
        id: "MUT003".to_string(),
        fault: "swap wire header order".to_string(),
        caught: !r3.matched,
        detail: format!("findings={}", r3.findings.len()),
    });

    // Mutation 4: Change JSON payload value
    let mut m4 = baseline.clone();
    m4.response.body = WireBody::Json {
        value: serde_json::json!({"ok": false, "count": 99}),
        raw: Some("{\"ok\":false,\"count\":99}".to_string()),
    };
    let r4 = diff_exchanges(std::slice::from_ref(&baseline), &[m4], &cfg);
    checks.push(MutationCheck {
        id: "MUT004".to_string(),
        fault: "alter JSON response body value".to_string(),
        caught: !r4.matched,
        detail: format!("findings={}", r4.findings.len()),
    });

    // Mutation 5: Unredacted JWT secret leak
    let leaked = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload123456.sig789";
    let hits = scan_for_unredacted_secrets(leaked);
    checks.push(MutationCheck {
        id: "MUT005".to_string(),
        fault: "inject unredacted JWT into cassette text".to_string(),
        caught: !hits.is_empty(),
        detail: hits.join("; "),
    });

    // Mutation 6: Tamper with cassette file on disk without updating SHA-256 lockfile
    let tmp_dir = std::env::temp_dir().join(format!("cli-anything-selftest-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let cassette_path = tmp_dir.join("case.cassette.jsonl");
    let caught_tamper = if let Ok((digest, redactions)) = save_cassette_jsonl(&cassette_path, &[baseline]) {
        let mut lock = CassetteLockfile::new("selftest");
        lock.cases.insert(
            "case".to_string(),
            CassetteCaseMeta {
                file: "case.cassette.jsonl".to_string(),
                sha256: digest,
                exchanges: 1,
                wildcard_pointers: Vec::new(),
                captured_with: "selftest".to_string(),
                redactions,
            },
        );
        let _ = std::fs::write(&cassette_path, "{\"tampered\":true}\n");
        lock.verify_dir(&tmp_dir).is_err()
    } else {
        false
    };
    let _ = std::fs::remove_dir_all(&tmp_dir);
    checks.push(MutationCheck {
        id: "MUT006".to_string(),
        fault: "tamper with cassette without updating cases.json SHA-256".to_string(),
        caught: caught_tamper,
        detail: if caught_tamper { "digest mismatch rejected" } else { "missed" }.to_string(),
    });

    let caught_count = checks.iter().filter(|c| c.caught).count();
    let total_count = checks.len();
    SelftestReport {
        passed: caught_count == total_count,
        caught_count,
        total_count,
        checks,
    }
}

fn sample_exchange() -> WireExchange {
    WireExchange {
        id: "ex_0001".to_string(),
        evidence_id: None,
        captured_at: None,
        request: WireRequest {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/todos?limit=10&cursor=c1".to_string(),
            protocol: TransportProtocol::Http2,
            headers: vec![
                OrderedHeader::new("Accept", "application/json"),
                OrderedHeader::new("X-Client-Version", "2.4.1"),
            ],
            content_encoding: ContentEncoding::Identity,
            body: WireBody::Empty,
        },
        response: WireResponse {
            status: 200,
            protocol: TransportProtocol::Http2,
            headers: vec![OrderedHeader::new("content-type", "application/json")],
            content_encoding: ContentEncoding::Identity,
            body: WireBody::Json {
                value: serde_json::json!({"ok": true, "count": 2}),
                raw: Some("{\"ok\":true,\"count\":2}".to_string()),
            },
            stream_frames: Vec::new(),
        },
        redactions: Vec::new(),
        volatile_pointers: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_catches_all_wire_mutations() {
        let report = run_wire_selftest();
        assert!(report.passed, "report: {:?}", report);
        assert_eq!(report.caught_count, report.total_count);
    }
}
