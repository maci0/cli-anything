# Performance Report (`cli-anything`)

Systematic measurement-driven optimization report following **measure → isolate → redesign → re-measure → verify**.

## 1. Environment & Reproduction

- **Baseline revision**: `8e04c5bc378cde1176204a3341f9d75db89d80d0` (`v0.5.0`)
- **Host**: Linux `6.18.65 #1-DevBox` x86_64, 2 vCPUs (`Intel Xeon @ 2.30GHz`, AVX2/BMI2, L1d 32 KiB, L2 256 KiB, L3 45 MiB), 7.8 GiB RAM
- **Toolchain**: `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0`, `--release` profile
- **Profiling tools**: `valgrind --tool=callgrind` (repeatable simulated `Ir` instruction counts) and `strace -c` (syscall counts & latency). `perf` and `bpftrace` are unavailable on this VM (`perf_event_paranoid = 2`, never weakened per policy); hardware PMU counters are therefore unverified.
- **Startup latency** (`--release`, 15 runs): `cli-anything --version` `p50 = 3.901 ms`; `cli-anything schema` `p50 = 4.395 ms`.

### Reproducible Commands
```bash
# Run core + 12-step logarithmic scaling benchmarks (1 -> 100B)
cargo build --release -p cli-anything --example perf_bench
./target/release/examples/perf_bench --scale --json > benches/results/optimized-v0.5.0.json

# Regenerate offline interactive HTML/SVG dashboard
python3 benches/generate_charts.py

# Profile syscalls & Callgrind instruction counts
strace -c ./target/release/examples/perf_bench --only e2e_workspace_gate
valgrind --tool=callgrind ./target/release/examples/perf_bench --only wire_redact_scan
```

- **Machine-readable results**: `benches/results/baseline-v0.5.0.json`, `benches/results/optimized-v0.5.0.json`, `benches/results/strace-e2e-{baseline,optimized}.txt`.
- **Interactive offline SVG/HTML dashboard**: `benches/charts/performance-dashboard.html`.

---

## 2. Core Benchmark Results (Baseline `v0.5.0` vs Optimized)

All benchmarks use synthetic deterministic fixtures (`apps/cli-anything/examples/perf_bench.rs`), warmup passes, `std::hint::black_box`, and identical `--release` builds.

| Benchmark | Workload | Samples | Baseline `p50` | Optimized `p50` | Optimized `p95` | Speedup | Peak RSS |
|---|---|---:|---:|---:|---:|---:|---:|
| `wire_diff` | 200 JSON fields + 20 headers | 25 | `1,014.759 ms` | **`0.322 ms`** | `0.374 ms` | **3,151× (-99.97%)** | `4,592 → 3,740 KiB` |
| `inspect_js_bundle` | 200 KB JS + 12 RSC chunks | 15 | `30.084 ms` | **`18.388 ms`** | `20.151 ms` | **1.64× (-38.9%)** | `12,536 → 11,936 KiB` |
| `inspect_native_elf` | 1 MB ELF binary | 15 | `72.021 ms` | **`50.785 ms`** | `54.704 ms` | **1.42× (-29.5%)** | `12,796 → 13,068 KiB` |
| `wire_redact_scan` | 100 KB corpus | 25 | `5.032 ms` | **`3.639 ms`** | `3.701 ms` | **1.38× (-27.7%)** | `5,080 → 5,288 KiB` |
| `e2e_workspace_gate` | 40 HAR entries (synth→gen→gate) | 10 | `83.799 ms` | **`66.059 ms`** | `72.991 ms` | **1.27× (-21.2%)** | `13,260 → 13,428 KiB` |
| `codegen_and_lint` | 100 endpoints | 15 | `5.736 ms` | **`4.945 ms`** | `5.316 ms` | **1.16× (-13.8%)** | `12,860 → 13,284 KiB` |
| `wire_symbolic` | 40 fields/exchange | 15 | `0.025 ms` | **`0.025 ms`** | `0.031 ms` | **1.00×** (noise floor) | `5,144 → 5,352 KiB` |

### Callgrind & Syscall Profiles
- **Callgrind `wire_redact_scan`** (28 calls × 100 KB, simulated `Ir`):
  - Total instructions: **`1,035,589,487` → `681,087,487` (-34.2%, -354.5M `Ir`)**
  - `__memcpy_avx_unaligned_erms`: **`112,982,433 (10.91%)` → `17,415,427 (2.56%)` (-84.6%)**
- **`strace -c` `e2e_workspace_gate`** (11 iterations):
  - Total syscalls: **`5,453` → `5,343` (-110 syscalls)**, kernel syscall time **`46.505 ms` → `41.252 ms` (-11.3%)**, process peak RSS **`5,980 → 5,752 KiB`**.

---

## 3. Accepted Optimizations & Algorithm Analysis

| Subsystem | Change | Algorithm / Technique & Reference | Complexity Before → After |
|---|---|---|---|
| `cli-anything-wire/src/diff.rs` | `LazyLock` UUID/timestamp regexes + per-call `CompiledNormalizer` + `Cow<str>` + `HashMap` header index + zero-clone `json_eq_normalized` | Hash-indexed lookup + precompiled regex + zero-clone tree comparison | $O(S \cdot (2+R) \cdot C_{\text{compile}} + H^2)$ → $O(R \cdot C_{\text{compile}} + S \cdot L + H)$ |
| `cli-anything-wire/src/redact.rs` | `LazyLock<RegexSet>` in `scan_for_unredacted_secrets` & `redact_secrets_once_cow`; single-pass `Cow<str>` control-char stripper; collapsed `scrub_privacy_text` loop; zero-alloc already-redacted guard | [Aho–Corasick](https://en.wikipedia.org/wiki/Aho%E2%80%93Corasick_algorithm) literal prefilter + multi-pattern DFA (`regex::RegexSet`) | $O(P \cdot C_{\text{compile}} + 64 \cdot R \cdot N)$ → $O(N)$ clean fast-path, single outer fixed-point |
| `cli-anything-wire/src/symbolic.rs` | $O(1)$ length & charset guards in `infer_string_transform` before Base64/SHA-256/case-fold | Early length/alphabet pruning | Avoids $O(S \cdot T)$ wasted SHA-256 & Base64 allocations |
| `cli-anything-inspect/src/{js_ast,js_shapes,web_frontend}.rs` | Single shared `oxc_parser` AST parse (`with_parsed_js_program` + `ShapeCollector::add_program`); check `span.end - span.start < 400` in `new_function` without `.to_string()` | Loop/parse fusion + zero-copy span check | 2–4× AST parses + $O(D \cdot S)$ string copies → 1× parse + $O(1)$ span check |
| `cli-anything-inspect/src/{cdp,lib}.rs` | `LazyLock` regexes in `cdp.rs` (5) & `extract_js_routes` (3); `extract_js_routes_regex_only` for HTML/`__NEXT_DATA__`/RSC chunks | Precompiled regex + fast-path literal guards | Eliminates 2× failed `oxc_parser` parses + 3× `Regex::new` per RSC chunk (33× faster at 1 KB) |
| `cli-anything-inspect/src/desktop.rs` | Whole-buffer `regex::bytes::RegexSet` auth & Tauri marker prefilters + `b'/'` pre-check in `scan_printable_ascii_bytes` | [Aho–Corasick](https://en.wikipedia.org/wiki/Aho%E2%80%93Corasick_algorithm) whole-buffer byte prefilter (`regex::bytes::RegexSet`) | $O(B \cdot 17 \cdot M)$ per-run naive scans + 2nd Tauri pass → 1× SIMD byte prefilter + single pass |
| `cli-anything-codegen/src/{skill,codegen,lib}.rs` | `LazyLock<RegexSet>` in `skill.rs` (9 secret/path patterns); `HashSet<&str>` + budget guard in `render_minimal_skill`; single `CliSpecDocument` serialization (`render_generated_main_rs_with_json`) | `RegexSet` + `HashSet` + pass reuse | $O(E \cdot C)$ + 2× deep-clone/pretty-JSON → $O(E + C)$ + 1× serialize |
| `cli-anything-engine/src/{gate,workspace}.rs` | Capture `Cargo.toml`/`main.rs` during `gate_security_hygiene` walk; `LazyLock` + fast-path pre-check in `redact_doc_example_secrets` | Single-pass I/O deduplication + zero-alloc fast-path | Eliminates duplicate file reads and per-string `Vec<u8>` allocs |

---

## 4. Logarithmic Scaling Sweeps (`1 → 100B`)

Labels: **`M`** = directly measured (`p50`), **`P`** = power-law projection ($\log t = a + b \log n$) from measured range, **`N/A`** = unsupported or bounded by explicit safety cap. Full 12-row JSON data in `benches/results/optimized-v0.5.0.json` and plotted in `benches/charts/performance-dashboard.html`.

| Scale ($N$) | `wire_diff` (fields) | `wire_redact_scan` (bytes) | `inspect_js_bundle` (bytes) | `inspect_native_elf` (bytes) | `codegen_and_lint` (endpoints) |
|---:|---:|---:|---:|---:|---:|
| `1` | `0.045 ms` (`M`) | `N/A` (min size) | `N/A` (min size) | `N/A` (min size) | `1.812 ms` (`M`) |
| `10` | `0.059 ms` (`M`) | `0.0002 ms` (`P`) | `0.0056 ms` (`P`) | `0.0005 ms` (`P`) | `1.943 ms` (`M`) |
| `100` | `0.168 ms` (`M`) | `0.0022 ms` (`M`) | `0.0377 ms` (`P`) | `0.0046 ms` (`P`) | `4.980 ms` (`M`) |
| `1K` | `1.560 ms` (`M`, 3,130× vs base) | `0.0161 ms` (`M`) | `0.2968 ms` (`M`, 33× vs base) | `0.0455 ms` (`M`) | `46.367 ms` (`M`) |
| `10K` | `6.620 ms` (`P`) | `0.3722 ms` (`M`) | `1.5804 ms` (`M`) | `0.4952 ms` (`M`) | `182.71 ms` (`P`) |
| `100K` | `34.18 ms` (`P`) | `3.9465 ms` (`M`) | `9.0018 ms` (`M`, 2.43× vs base) | `4.8555 ms` (`M`) | `892.65 ms` (`P`) |
| `1M` | `176.5 ms` (`P`) | `39.019 ms` (`M`) | `97.801 ms` (`M`, 1.39× vs base) | `49.027 ms` (`M`) | `4.36 s` (`P`) |
| `10M` | `911.1 ms` (`P`) | `535.2 ms` (`P`) | `538.6 ms` (`P`) | `487.37 ms` (`M`, 1.53× vs base) | `21.31 s` (`P`) |
| `100M` | `4.70 s` (`P`) | `6.57 s` (`P`) | `N/A` (`max_bundle_bytes`) | `5.01 s` (`P`) | `104.1 s` (`P`) |
| `1B` | `24.29 s` (`P`) | `80.68 s` (`P`) | `N/A` (`max_bundle_bytes`) | `N/A` (512 MiB cap) | `508.6 s` (`P`) |
| `10B` | `125.4 s` (`P`) | `990.6 s` (`P`) | `N/A` (`max_bundle_bytes`) | `N/A` (512 MiB cap) | `2,485 s` (`P`) |
| `100B` | `647.3 s` (`P`) | `12,162 s` (`P`) | `N/A` (`max_bundle_bytes`) | `N/A` (512 MiB cap) | `12,140 s` (`P`) |

---

## 5. Remaining Bottlenecks & Verification

- **Remaining bottlenecks** (lower ROI or bounded by durability/policy):
  - `e2e_workspace_gate` executes 8 sequential `fsync`s (`atomic_write_checked`) per synthesis by design for crash durability (`AGENTS.md`).
  - `inspect_native_elf` ASCII run extraction still scans runs containing `/` with string `.find()` calls (~20 MB/s); further speedup would require SIMD `memchr` multi-needle URL scanning.
  - `wire_redact_scan` on dense-secret corpora spends ~47% of instructions inside `regex` DFA matching for `RE_KV_SECRET` and `RE_EMAIL`.
- **Verification**: Full `cargo xtask ci && cargo xtask sbom` (layers, secrets, env-surface, deps, docs-check, `clippy --workspace --all-targets -- -D warnings`, all unit/integration/fuzz tests, `schemas`, `contracts`, two-tree byte-identical `repro-check`, `selftest` 9/9, `score --binary` 100/100).
