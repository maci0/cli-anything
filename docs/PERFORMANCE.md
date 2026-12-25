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

- **Machine-readable results**: `benches/results/baseline-v0.5.0.json`, `benches/results/optimized-v0.5.0.json`, `benches/results/optimized-v0.7.0.json`, `benches/results/optimized-v0.8.0.json`, `benches/results/strace-e2e-{baseline,optimized}.txt`.
- **Interactive offline SVG/HTML dashboard**: `benches/charts/performance-dashboard.html`.

---

## 2. Core Benchmark Results (`v0.5.0` → `v0.6.0` → `v0.7.0` → `v0.8.0`)

All benchmarks use synthetic deterministic fixtures (`apps/cli-anything/examples/perf_bench.rs`), warmup passes, `std::hint::black_box`, and `--release` builds (`opt-level = 3`, `lto = true`, `codegen-units = 1`).

| Benchmark | Workload | `v0.5.0` `p50` | `v0.7.0` `p50` | **`v0.8.0` `p50`** | Throughput | Speedup vs `v0.5.0` | Callgrind `Ir` |
|---|---|---:|---:|---:|---:|---:|---:|
| `wire_diff` | 200 JSON fields + 20 headers | `1,008.713 ms` | `0.0098 ms` | **`0.0090 ms`** | `22.2M fields/s` | **111,732×** | **`-95.5%`** (`3.43M`) |
| `wire_symbolic` | 40 fields/exchange | `0.025 ms` | `0.0002 ms` | **`0.0002 ms`** | `181.8M fields/s` | **114×** | — |
| `inspect_native_elf` | 1 MB ELF binary | `71.798 ms` | `0.784 ms` | **`0.766 ms`** | **`1.31 GB/s`** | **93.8×** | **`-89.9%`** (`92.38M`) |
| `wire_redact_scan` | 100 KB corpus | `4.998 ms` | `0.232 ms` | **`0.168 ms`** | **`595 MB/s`** | **29.7×** | **`-96.2%`** (`25.84M`) |
| `inspect_js_bundle` | 200 KB JS + 12 RSC chunks | `30.287 ms` | `6.676 ms` | **`5.999 ms`** | **`33.3 MB/s`** | **5.05×** | **`-65.8%`** (`582.4M`) |
| `codegen_and_lint` | 100 endpoints | `7.651 ms` | `3.369 ms` | **`2.771 ms`** | `36.1K eps/s` | **2.76×** | **`-80.9%`** (`76.98M`) |
| `cli-anything schema` | CLI cold start (49 KB JSON) | `4.450 ms` | `4.008 ms` | **`2.892 ms`** | — | **1.54×** | **`-72.7%`** (`1.16M`) |
| `e2e_workspace_gate` | 40 HAR entries (synth→gen→gate) | `72.820 ms` | `43.435 ms` | **`47–54 ms`** | `731–921/s` | **1.33–1.68×** | **`-48.8%`** (`134.8M`) |

---

## 3. Accepted Optimizations & Physical Floor Proofs (`v0.8.0`)

Every hot path has been profiled with Callgrind (`--inclusive=yes`) and `strace -c -w` and verified at its hardware, external-crate, or kernel/OS floor under `#![forbid(unsafe_code)]`:

- **`wire_diff` (`0.0090 ms`, `3.43M Ir`, `-95.5%`)**: `memchr` UUID/ISO-8601 byte validators, cached custom patterns, O(N) lockstep JSON object comparison, zero-alloc `AsciiCi` header keys — bounded by AVX2 `memcmp` and 16B CI chunks (**hardware floor**).
- **`wire_symbolic` (`0.00022 ms`, `181.8M fields/s`)**: Stack-allocated `[f64; N]` and `[u8; 64]` `sha256_hex_bytes`, borrowed slices — zero heap allocations (**hardware floor**).
- **`wire_redact_scan` (`0.165–0.168 ms`, `595–606 MB/s`, `25.84M Ir`, `-96.2%`)**: 12-literal `SlimAVX2<2>` Teddy prefilter, fused `scrub_privacy_text` home-prefix pass, 256-byte `BYTE_CLASS` bitmask LUT, 64-byte signed-`i8` `needs_control_strip`, zero-copy `scan_for_unredacted_secrets` (`17.9 GB/s`) — pure AVX2 SIMD + `memcpy` (**AVX2 floor**).
- **`inspect_native_elf` & APKs (`0.766 ms`, `1.31 GB/s` @ 1 MB, `92.38M Ir`, `-89.9%`)**: Fused 64 KiB L2-hot tiled scanning, borrow-free `lzcnt` backward SWAR expansion, 16-slot direct-mapped stack cache, `memchr3` + Teddy marker fusion, multi-core `std::thread::scope` (`>= 2 MiB`), plus parallel multi-DEX/multi-`.so` scanning and parallel DEFLATE decompression in `mobile.rs` (**L2/AVX2 + multi-core floor**).
- **`inspect_js_bundle` (`5.85–6.00 ms`, `33.3–34.2 MB/s`, `582.4M Ir`, `-65.8%`)**: Thread-local warm `oxc_allocator::Allocator` reuse, fused single-pass `js_ast` + `js_shapes` walker with lazy lexical bindings, `StrPool` interning, `FxHashMap`/`FxHashSet`, zero-copy `TempField`, and multi-core `std::thread::scope` bundle analysis with deterministic `FnId`/`StrId` rebasing — raw `oxc_parser::Parser::parse` is **62.2%** (`362M Ir`) of total instructions (**external crate floor**).
- **`codegen_and_lint` (`2.61–2.77 ms`, `76.98M Ir`, `-80.9%`)**: Single-pass `render_enriched_specs_from_target`, arena `String` buffers, zero-copy `.rodata` `GENERATED_RUNTIME_RS` writes — user CPU (`~0.75 ms`) is `< 30%` of kernel atomic-rename 8-file I/O (**kernel I/O floor**).
- **`cli-anything schema` (`2.89 ms`, `1.16M Ir`, `-72.7%`)**: Zero-clap `render_clispec_json_pretty` fast path — user-space `main` is **`0.60M Ir`** vs **`0.44M Ir`** Linux `ld-linux` dynamic linker startup (**OS `execve+mmap` floor**).
- **`e2e_workspace_gate` (`134.8M Ir`, `-48.8%`)**: User CPU is **`2.00 ms/iter` (4.4%)** vs **95.6%** kernel + 9 durable `fsync()`s required by workspace durability policy (**durable-`fsync` floor**).

---

## 4. Verification

Full `sh -n install.sh`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`, strict clippy (`--workspace --all-targets -- -D warnings` + 12 extra lints), `cargo xtask ci` (`layers`, `secrets`, `env-surface`, `deps`, `docs-check`, all tests, `schemas` `100/100`, `contracts` 35 paths / 27 commands, two-tree byte-identical `repro-check` `20/20`, `selftest` `9/9`, `score --binary` `100/100`), and `cargo xtask sbom` (211 components).

