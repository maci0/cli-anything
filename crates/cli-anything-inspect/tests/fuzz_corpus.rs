//! Deterministic seeded PRNG (`SplitMix64`, zero external dependencies) mutation fuzz
//! harness exercising every untrusted text and binary parser in `cli-anything-inspect`.
//!
//! Each target runs 64+ deterministic mutations (truncation, bit-flips, huge length
//! headers, integer-overflow sizes, deeply nested brackets/tags, control chars, and
//! random bytes), asserting zero panics and bounded execution time (< 5s total).

use cli_anything_inspect::{
    extract_js_ast_endpoints, extract_js_routes, extract_script_urls, extract_web_hydration,
    inspect_android_apk_bytes, inspect_appimage_bytes, inspect_deb_bytes, inspect_dmg_bytes,
    inspect_electron_asar_bytes, inspect_ios_ipa_bytes, inspect_jvm_archive_bytes,
    inspect_macos_app_zip_bytes, inspect_macos_pkg_bytes, inspect_native_binary_bytes,
    inspect_rpm_bytes, inspect_tar_gz_bytes, parse_yaml_to_json, synthesize_from_asyncapi,
    synthesize_from_graphql_introspection, synthesize_from_graphql_sdl, synthesize_from_har,
    synthesize_from_openapi, synthesize_from_postman_collection, synthesize_from_proto,
    synthesize_from_wsdl,
};
use cli_anything_ir::PolicyMode;
use std::time::{Duration, Instant};

const MUTATIONS_PER_PARSER: usize = 64;

/// Deterministic 64-bit SplitMix64 PRNG (zero external dependencies).
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn fill_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let w = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&w[..take]);
        }
        out
    }
}

/// Applies deterministic security-focused mutations to a seed byte slice.
fn mutate_bytes(seed: &[u8], iter: usize, rng: &mut SplitMix64) -> Vec<u8> {
    let mut buf = seed.to_vec();
    match iter % 8 {
        // 0: Truncation at boundary or random offset
        0 => {
            if !buf.is_empty() {
                let cut = rng.next_usize(buf.len());
                buf.truncate(cut);
            }
        }
        // 1: Bit-flips across 1..=8 positions
        1 => {
            if !buf.is_empty() {
                let flips = 1 + rng.next_usize(8);
                for _ in 0..flips {
                    let idx = rng.next_usize(buf.len());
                    let bit = 1u8 << (rng.next_usize(8) as u8);
                    buf[idx] ^= bit;
                }
            }
        }
        // 2: Splice huge length headers / integer-overflow sizes into header bytes
        2 => {
            let overflow_patterns: &[&[u8]] = &[
                &u32::MAX.to_le_bytes(),
                &u32::MAX.to_be_bytes(),
                &(i32::MAX as u32).to_le_bytes(),
                &0x8000_0000u32.to_le_bytes(),
                &u64::MAX.to_le_bytes(),
                &u64::MAX.to_be_bytes(),
            ];
            let pat = overflow_patterns[rng.next_usize(overflow_patterns.len())];
            if buf.len() >= pat.len() {
                let pos = rng.next_usize(buf.len() - pat.len() + 1);
                buf[pos..pos + pat.len()].copy_from_slice(pat);
            } else {
                buf.extend_from_slice(pat);
            }
        }
        // 3: Insert deeply nested brackets / XML tags / braces
        3 => {
            let depth = 64 + rng.next_usize(96);
            let nesting = match rng.next_usize(4) {
                0 => format!("{}{}", "{".repeat(depth), "}".repeat(depth)),
                1 => format!("{}{}", "[".repeat(depth), "]".repeat(depth)),
                2 => format!("{}{}", "<a>".repeat(depth), "</a>".repeat(depth)),
                _ => format!("{}{}", "(".repeat(depth), ")".repeat(depth)),
            };
            let pos = if buf.is_empty() {
                0
            } else {
                rng.next_usize(buf.len())
            };
            buf.splice(pos..pos, nesting.into_bytes());
        }
        // 4: Inject ASCII control chars, NULs, ANSI escapes, and zero-width UTF-8
        4 => {
            let controls: &[&[u8]] = &[
                b"\x00\x01\x02\x1f\x7f",
                b"\x1b[31m\x1b[0m",
                "\u{200B}\u{FEFF}\u{0007}".as_bytes(),
            ];
            let inject = controls[rng.next_usize(controls.len())];
            let pos = if buf.is_empty() {
                0
            } else {
                rng.next_usize(buf.len())
            };
            buf.splice(pos..pos, inject.iter().copied());
        }
        // 5: Duplicate a slice to trigger length/offset mismatches
        5 => {
            if buf.len() >= 4 && buf.len() < 4096 {
                let start = rng.next_usize(buf.len());
                let len = (1 + rng.next_usize(64)).min(buf.len() - start);
                let chunk = buf[start..start + len].to_vec();
                let dst = rng.next_usize(buf.len());
                buf.splice(dst..dst, chunk);
            }
        }
        // 6: Pure random bytes of small-to-medium length
        6 => {
            let len = rng.next_usize(512);
            buf = rng.fill_bytes(len);
        }
        // 7: Preserve magic header (first 4..=16 bytes) + random mutated body
        _ => {
            let keep = buf.len().min(4 + rng.next_usize(13));
            buf.truncate(keep);
            let tail_len = rng.next_usize(256);
            buf.extend_from_slice(&rng.fill_bytes(tail_len));
        }
    }
    buf
}

fn mutate_text(seed: &str, iter: usize, rng: &mut SplitMix64) -> String {
    let bytes = mutate_bytes(seed.as_bytes(), iter, rng);
    String::from_utf8_lossy(&bytes).into_owned()
}

const SEED_YAML: &str = r#"openapi: "3.1.0"
info:
  title: Fuzz API
  version: "1.0.0"
servers:
  - url: https://api.example.com
paths:
  /v1/items/{id}:
    get:
      summary: Get item
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
"#;

const SEED_OPENAPI_JSON: &str = r#"{
  "openapi": "3.1.0",
  "info": { "title": "Fuzz", "version": "1.0.0" },
  "servers": [{ "url": "https://api.example.com" }],
  "paths": { "/v1/pets": { "get": { "summary": "List pets" } } }
}"#;

const SEED_ASYNCAPI: &str = r#"{
  "asyncapi": "2.6.0",
  "info": { "title": "Events", "version": "1.0.0" },
  "servers": { "prod": { "url": "wss://events.example.com/ws", "protocol": "wss" } },
  "channels": {
    "orders/created": {
      "publish": { "operationId": "publishOrder" },
      "subscribe": { "operationId": "subscribeOrder" }
    }
  }
}"#;

const SEED_WSDL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"
             xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
             name="OrderService"
             targetNamespace="http://example.com/orders">
  <portType name="OrderPortType">
    <operation name="GetOrder">
      <input message="tns:GetOrderRequest"/>
      <output message="tns:GetOrderResponse"/>
    </operation>
  </portType>
  <service name="OrderService">
    <port name="OrderPort" binding="tns:OrderBinding">
      <soap:address location="https://soap.example.com/orders"/>
    </port>
  </service>
</definitions>"#;

const SEED_PROTO: &str = r#"syntax = "proto3";
package acme.orders.v1;
message GetOrderRequest { string id = 1; }
message GetOrderResponse { string id = 1; int64 total_cents = 2; }
service OrderService {
  rpc GetOrder(GetOrderRequest) returns (GetOrderResponse);
}"#;

const SEED_GQL_INTROSPECTION: &str = r#"{
  "data": {
    "__schema": {
      "queryType": { "name": "Query" },
      "mutationType": null,
      "types": [
        {
          "kind": "OBJECT",
          "name": "Query",
          "fields": [
            { "name": "viewer", "args": [], "type": { "kind": "SCALAR", "name": "String" } }
          ]
        }
      ]
    }
  }
}"#;

const SEED_GQL_SDL: &str = r#"type Query {
  item(id: ID!): Item
  items(limit: Int = 20): [Item!]!
}
type Mutation {
  createItem(title: String!): Item
}
type Item {
  id: ID!
  title: String!
}"#;

const SEED_POSTMAN: &str = r#"{
  "info": {
    "name": "Fuzz Collection",
    "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
  },
  "item": [
    {
      "name": "List items",
      "request": {
        "method": "GET",
        "url": "https://api.example.com/v1/items"
      }
    }
  ]
}"#;

const SEED_HAR: &str = r#"{
  "log": {
    "version": "1.2",
    "creator": { "name": "fuzz", "version": "1.0" },
    "entries": [
      {
        "startedDateTime": "2026-01-01T00:00:00Z",
        "request": {
          "method": "GET",
          "url": "https://api.example.com/v1/items",
          "headers": [],
          "queryString": []
        },
        "response": {
          "status": 200,
          "statusText": "OK",
          "headers": [{ "name": "content-type", "value": "application/json" }],
          "content": { "mimeType": "application/json", "text": "{\"items\":[]}" }
        }
      }
    ]
  }
}"#;

const SEED_JS: &str = r#"
export async function fetchItems(id) {
  const res = await fetch(`https://api.example.com/v1/items/${id}`, { method: "GET" });
  return res.json();
}
axios.post("/api/v2/orders", { count: 1 });
"#;

const SEED_HTML: &str = r#"<!doctype html>
<html>
  <head><script src="/assets/app.js"></script></head>
  <body>
    <script id="__NEXT_DATA__" type="application/json">{"buildId":"abc","props":{"api":"/api/v1/users"}}</script>
    <script type="application/ld+json">{"@type":"WebApplication","url":"https://app.example.com"}</script>
  </body>
</html>"#;

// Minimal binary magic seeds to reach deep parser branches before mutating.
const SEED_ZIP: &[u8] = b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00testPK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const SEED_GZIP: &[u8] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const SEED_DEB: &[u8] = b"!<arch>\ndebian-binary   0           0     0     100644  4         `\n2.0\n";
const SEED_RPM: &[u8] = b"\xed\xab\xee\xdb\x03\x00\x00\x00\x00\x01fuzz-pkg\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const SEED_APPIMAGE: &[u8] = b"\x7fELF\x02\x01\x01\x00AI\x02\x00\x00\x00\x00\x00hsqs\x00\x00\x00\x00";
const SEED_DMG: &[u8] = b"koly\x00\x00\x00\x04\x00\x00\x02\x00\x00\x00\x00\x00";
const SEED_ELF: &[u8] = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00https://api.example.com/v1/elf\x00";
const SEED_PE: &[u8] = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00PE\x00\x00https://api.example.com/v1/pe\x00";
const SEED_MACHO: &[u8] = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01\x03\x00\x00\x00\x02\x00\x00\x00https://api.example.com/v1/macho\x00";
const SEED_ASAR: &[u8] = b"\x04\x00\x00\x00\x18\x00\x00\x00\x14\x00\x00\x00\x10\x00\x00\x00{\"files\":{}}    ";

fn run_bounded<F: FnMut(usize, &mut SplitMix64)>(name: &str, seed: u64, mut f: F) {
    let start = Instant::now();
    let mut rng = SplitMix64::new(seed);
    for i in 0..MUTATIONS_PER_PARSER {
        f(i, &mut rng);
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "fuzz parser '{name}' exceeded 5s budget: took {elapsed:?}"
    );
}

#[test]
fn fuzz_yaml_and_openapi() {
    // Explicit CWE-835 regression cases for FlowCursor malformed delimiters and deep nesting.
    let deep_arrays = format!("{}{}", "[".repeat(128), "]".repeat(128));
    let deep_objects = format!("{}{}", "{".repeat(128), "}".repeat(128));
    for adversarial in [
        "[}",
        "{]",
        "[:",
        "[: ]",
        "{[}",
        "[,,]",
        "key: [}",
        "key: {]",
        "key: [:",
        deep_arrays.as_str(),
        deep_objects.as_str(),
    ] {
        let _ = parse_yaml_to_json(adversarial);
    }
    assert!(
        parse_yaml_to_json(&deep_arrays).is_err(),
        "deeply nested YAML flow array must be rejected by MAX_FLOW_DEPTH"
    );
    assert!(
        parse_yaml_to_json(&deep_objects).is_err(),
        "deeply nested YAML flow object must be rejected by MAX_FLOW_DEPTH"
    );

    run_bounded("yaml_openapi", 0xC11A_0001, |i, rng| {
        let yaml_mut = mutate_text(SEED_YAML, i, rng);
        let _ = parse_yaml_to_json(&yaml_mut);
        let _ = synthesize_from_openapi("fuzz", "fuzz.yaml", &yaml_mut, PolicyMode::CleanRoom);

        let openapi_mut = mutate_text(SEED_OPENAPI_JSON, i, rng);
        let _ = synthesize_from_openapi("fuzz", "fuzz.json", &openapi_mut, PolicyMode::CleanRoom);
    });
}

#[test]
fn fuzz_asyncapi() {
    run_bounded("asyncapi", 0xC11A_0002, |i, rng| {
        let asyncapi_mut = mutate_text(SEED_ASYNCAPI, i, rng);
        let _ = synthesize_from_asyncapi(
            "fuzz",
            "fuzz.asyncapi.json",
            &asyncapi_mut,
            PolicyMode::CleanRoom,
        );
    });
}

#[test]
fn fuzz_wsdl_soap() {
    run_bounded("wsdl", 0xC11A_0003, |i, rng| {
        let wsdl_mut = mutate_text(SEED_WSDL, i, rng);
        let _ = synthesize_from_wsdl("fuzz", "fuzz.wsdl", &wsdl_mut, PolicyMode::CleanRoom);
    });
}

#[test]
fn fuzz_grpc_proto() {
    run_bounded("proto", 0xC11A_0004, |i, rng| {
        let proto_mut = mutate_text(SEED_PROTO, i, rng);
        let _ = synthesize_from_proto("fuzz", "fuzz.proto", &proto_mut, PolicyMode::CleanRoom);
    });
}

#[test]
fn fuzz_graphql_introspection_and_sdl() {
    run_bounded("graphql", 0xC11A_0005, |i, rng| {
        let gql_intro_mut = mutate_text(SEED_GQL_INTROSPECTION, i, rng);
        let _ = synthesize_from_graphql_introspection(
            "fuzz",
            "intro.json",
            &gql_intro_mut,
            PolicyMode::CleanRoom,
        );

        let gql_sdl_mut = mutate_text(SEED_GQL_SDL, i, rng);
        let _ = synthesize_from_graphql_sdl(
            "fuzz",
            "schema.graphql",
            &gql_sdl_mut,
            "https://api.example.com/graphql",
            PolicyMode::CleanRoom,
        );
    });
}

#[test]
fn fuzz_postman_and_har() {
    run_bounded("postman_har", 0xC11A_0006, |i, rng| {
        let postman_mut = mutate_text(SEED_POSTMAN, i, rng);
        let _ = synthesize_from_postman_collection(
            "fuzz",
            "postman.json",
            &postman_mut,
            PolicyMode::CleanRoom,
        );

        let har_mut = mutate_text(SEED_HAR, i, rng);
        let _ = synthesize_from_har("fuzz", "fuzz.har", &har_mut, PolicyMode::CleanRoom);
    });
}

#[test]
fn fuzz_mobile_apk_and_ipa() {
    run_bounded("mobile", 0xC11A_0007, |i, rng| {
        let apk_mut = mutate_bytes(SEED_ZIP, i, rng);
        let _ = inspect_android_apk_bytes("fuzz.apk", &apk_mut, PolicyMode::AuthorizedDeep);

        let ipa_mut = mutate_bytes(SEED_ZIP, i, rng);
        let _ = inspect_ios_ipa_bytes("fuzz.ipa", &ipa_mut, PolicyMode::AuthorizedDeep);
    });
}

#[test]
fn fuzz_desktop_archives_and_packages() {
    run_bounded("desktop_archives", 0xC11A_0008, |i, rng| {
        let deep = PolicyMode::AuthorizedDeep;
        let zip_mut = mutate_bytes(SEED_ZIP, i, rng);
        let _ = inspect_macos_app_zip_bytes("fuzz.zip", &zip_mut, deep);
        let _ = inspect_jvm_archive_bytes("fuzz.jar", &zip_mut, deep);

        let tgz_mut = mutate_bytes(SEED_GZIP, i, rng);
        let _ = inspect_tar_gz_bytes("fuzz.tar.gz", &tgz_mut, deep);

        let deb_mut = mutate_bytes(SEED_DEB, i, rng);
        let _ = inspect_deb_bytes("fuzz.deb", &deb_mut, deep);

        let rpm_mut = mutate_bytes(SEED_RPM, i, rng);
        let _ = inspect_rpm_bytes("fuzz.rpm", &rpm_mut, deep);

        let appimage_mut = mutate_bytes(SEED_APPIMAGE, i, rng);
        let _ = inspect_appimage_bytes("fuzz.AppImage", &appimage_mut, deep);

        let dmg_mut = mutate_bytes(SEED_DMG, i, rng);
        let _ = inspect_dmg_bytes("fuzz.dmg", &dmg_mut, deep);

        let pkg_mut = mutate_bytes(b"xar!\x00\x1c\x00\x01\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x20\x00\x00\x00\x01\x78\x9c\x03\x00\x00\x00\x00\x01", i, rng);
        let _ = inspect_macos_pkg_bytes("fuzz.pkg", &pkg_mut, deep);

        let asar_mut = mutate_bytes(SEED_ASAR, i, rng);
        let _ = inspect_electron_asar_bytes("fuzz.asar", &asar_mut, deep);
    });
}

#[test]
fn fuzz_native_elf_pe_macho() {
    run_bounded("native_binaries", 0xC11A_0009, |i, rng| {
        let native_seed = match i % 3 {
            0 => SEED_ELF,
            1 => SEED_PE,
            _ => SEED_MACHO,
        };
        let native_mut = mutate_bytes(native_seed, i, rng);
        let _ = inspect_native_binary_bytes("fuzz.bin", &native_mut, PolicyMode::AuthorizedDeep);
    });
}

#[test]
fn fuzz_web_js_ast_and_html() {
    run_bounded("web_js_html", 0xC11A_000A, |i, rng| {
        let js_mut = mutate_text(SEED_JS, i, rng);
        let _ = extract_js_ast_endpoints(&js_mut, "bundle.tsx");
        let _ = extract_js_routes(&js_mut);

        let html_mut = mutate_text(SEED_HTML, i, rng);
        let _ = extract_web_hydration(&html_mut);
        let _ = extract_script_urls("https://app.example.com/", &html_mut);
    });
}

#[test]
fn fuzz_compressed_zstd_xz_bz2_streams() {
    const SEED_ZSTD: &[u8] = b"\x28\xb5\x2f\xfd\x20\x04\x21\x00\x00hello";
    const SEED_XZ: &[u8] = b"\xfd\x37\x7a\x58\x5a\x00\x00\x04\xe6\xd6\xb4\x46\x00\x00\x00\x00\x1c\xdf\x44\x21\x1f\xb6\xf3\x7d\x01\x00\x00\x00\x00\x04\x59\x5a";
    const SEED_BZ2: &[u8] = b"BZh91AY&SY\x00\x00\x00\x01\x00\x00\x00\x00";
    run_bounded("zstd_xz_bz2", 0xC11A_000B, |i, rng| {
        let seed = match i % 3 {
            0 => SEED_ZSTD,
            1 => SEED_XZ,
            _ => SEED_BZ2,
        };
        let mut_bytes = mutate_bytes(seed, i, rng);
        let _ = cli_anything_inspect::desktop::maybe_decompress_single_stream("fuzz.stream", &mut_bytes);
        let _ = inspect_tar_gz_bytes("fuzz.tar.zst", &mut_bytes, PolicyMode::AuthorizedDeep);
    });
}
