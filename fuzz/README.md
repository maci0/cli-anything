# Fuzz & Mutation Corpus Harness (`cli-anything`)

`cli-anything` treats every inspected specification, archive, binary, and web payload as untrusted input. All workspace crates enforce `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, and `clippy::panic = "deny"`.

## Deterministic CI Regression Corpus

The zero-dependency deterministic mutation suite lives in:

- `crates/cli-anything-inspect/tests/fuzz_corpus.rs`

It uses a seeded `SplitMix64` PRNG (`0xC11A_A174_2026_0001`) to run 64+ structured mutations per parser (truncation, bit-flips, huge length headers / integer-overflow sizes, deeply nested brackets/tags, control characters & ANSI escapes, slice duplication, and random bytes) across every untrusted parser in `cli-anything-inspect`:

| Category | Parsers Covered |
| --- | --- |
| Specs & Schemas | `parse_yaml_to_json`, `synthesize_from_openapi`, `synthesize_from_asyncapi`, `synthesize_from_wsdl`, `synthesize_from_proto`, `synthesize_from_graphql_introspection`, `synthesize_from_graphql_sdl`, `synthesize_from_postman_collection`, `synthesize_from_har` |
| Mobile Bundles | `inspect_android_apk_bytes` (APK), `inspect_ios_ipa_bytes` (IPA) |
| Desktop & Packages | `inspect_macos_app_zip_bytes` (`.zip`), `inspect_tar_gz_bytes` (`.tar.gz`), `inspect_jvm_archive_bytes` (`.jar`), `inspect_deb_bytes` (`.deb`), `inspect_rpm_bytes` (`.rpm`), `inspect_appimage_bytes` (`.AppImage`), `inspect_dmg_bytes` (`.dmg`), `inspect_electron_asar_bytes` (`.asar`), `inspect_native_binary_bytes` (ELF / PE / Mach-O) |
| Web Frontends | `extract_js_ast_endpoints`, `extract_js_routes`, `extract_web_hydration`, `extract_script_urls` |

Run the deterministic corpus locally or in CI:

```bash
cargo test -p cli-anything-inspect --test fuzz_corpus
```

The suite asserts zero panics and enforces a `< 5s` total execution budget.

## Coverage-Guided Fuzzing with `cargo-fuzz`

For deeper coverage-guided exploration beyond the deterministic CI corpus, install `cargo-fuzz` (requires nightly Rust) and run libFuzzer targets against the same pure-Rust entry points:

```bash
cargo install cargo-fuzz
rustup toolchain install nightly
```

Example libFuzzer harness target (e.g., `fuzz/fuzz_targets/inspect_all.rs`):

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use cli_anything_ir::PolicyMode;

fuzz_target!(|data: &[u8]| {
    let deep = PolicyMode::AuthorizedDeep;
    let _ = cli_anything_inspect::inspect_android_apk_bytes("fuzz.apk", data, deep);
    let _ = cli_anything_inspect::inspect_ios_ipa_bytes("fuzz.ipa", data, deep);
    let _ = cli_anything_inspect::inspect_tar_gz_bytes("fuzz.tar.gz", data, deep);
    let _ = cli_anything_inspect::inspect_native_binary_bytes("fuzz.bin", data, deep);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = cli_anything_inspect::parse_yaml_to_json(text);
        let _ = cli_anything_inspect::synthesize_from_openapi("fuzz", "fuzz.yaml", text, PolicyMode::CleanRoom);
        let _ = cli_anything_inspect::extract_js_ast_endpoints(text, "fuzz.tsx");
    }
});
```

Run with sanitizers and time/RSS bounds:

```bash
cargo +nightly fuzz run inspect_all -- -max_total_time=300 -rss_limit_mb=2048
```

When a crashing or slow input is discovered, minimize it with `cargo +nightly fuzz tmin` and add the minimized regression case as a deterministic seed in `crates/cli-anything-inspect/tests/fuzz_corpus.rs`.
