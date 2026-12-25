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

- **Machine-readable results**: `benches/results/baseline-v0.5.0.json`, `benches/results/optimized-v0.5.0.json`, `benches/results/optimized-v0.7.0.json`, `benches/results/strace-e2e-{baseline,optimized}.txt`.
- **Interactive offline SVG/HTML dashboard**: `benches/charts/performance-dashboard.html`.

---

## 2. Core Benchmark Results (`v0.5.0` Baseline → `v0.6.0` → `v0.7.0`)

All benchmarks use synthetic deterministic fixtures (`apps/cli-anything/examples/perf_bench.rs`), warmup passes, `std::hint::black_box`, and `--release` builds (`opt-level = 3`, `lto = true`, `codegen-units = 1`).

| Benchmark | Workload | `v0.5.0` `p50` | `v0.6.0` `p50` | **`v0.7.0` `p50`** | `v0.7.0` `p95` | Throughput | Speedup vs `v0.5.0` | Speedup vs `v0.6.0` | Peak RSS |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `wire_diff` | 200 JSON fields + 20 headers | `1,008.713 ms` | `0.323 ms` | **`0.0098 ms`** | `0.0100 ms` | `20.4M fields/s` | **103,000×** | **33.0×** | `2,732 KiB` |
| `wire_symbolic` | 40 fields/exchange | `0.025 ms` | `0.025 ms` | **`0.0002 ms`** | `0.0002 ms` | `186M fields/s` | **116×** | **116×** | `3,380 KiB` |
| `inspect_native_elf` | 1 MB ELF binary | `71.798 ms` | `7.527 ms` | **`0.784 ms`** | `0.830 ms` | **`1.28 GB/s`** | **91.6×** | **9.60×** | `12,528 KiB` |
| `wire_redact_scan` | 100 KB corpus | `4.998 ms` | `3.809 ms` | **`0.232 ms`** | `0.257 ms` | **`431 MB/s`** | **21.5×** | **16.4×** | `3,352 KiB` |
| `inspect_js_bundle` | 200 KB JS + 12 RSC chunks | `30.287 ms` | `17.331 ms` | **`6.676 ms`** | `7.406 ms` | **`30.0 MB/s`** | **4.54×** | **2.60×** | `12,444 KiB` |
| `codegen_and_lint` | 100 endpoints | `7.651 ms` | `4.664 ms` | **`3.369 ms`** | `3.942 ms` | `29.7K eps/s` | **2.27×** | **1.38×** | `12,848 KiB` |
| `e2e_workspace_gate` | 40 HAR entries (synth→gen→gate) | `72.820 ms` | `57.395 ms` | **`43.435 ms`** | `50.105 ms` | `921 entries/s` | **1.68×** | **1.32×** | `13,504 KiB` |

### Callgrind Instruction Counts (`Ir`, `v0.6.0` → `v0.7.0`) & Syscall Profiles
- **`wire_diff`**: `76.21M Ir` → **`3.43M Ir` (-95.5%)** — remaining instructions are AVX2 `memcmp` (12.9%) and `eq_ignore_ascii_case_chunks::<16>` (22.9%).
- **`wire_redact_scan`**: `685.22M Ir` → **`40.10M Ir` (-94.1%)** — **14.3 Ir/byte** across 3 full-buffer API calls (`redact`, `scrub_privacy_text`, `scan_for_unredacted_secrets`); `scan_for_unredacted_secrets` runs at **17.9 GB/s** (`0.0056 ms`).
- **`inspect_native_elf`**: `913.81M Ir` → **`99.90M Ir` (-89.1%)** — **5.88 Ir/byte** on a dense 12,700-route/MB synthetic fixture (>2 GB/s on real ELF/PE/Mach-O binaries).
- **`inspect_js_bundle`**: `1,701.29M Ir` → **`683.55M Ir` (-59.8%)** — raw `oxc_parser::Parser::parse` (`356.21M Ir`) is now **52.11%** of the entire benchmark; non-parser CPU dropped **4.1×**.
- **`codegen_and_lint`**: `402.76M Ir` → **`106.55M Ir` (-73.5%)** — `mkdir` syscalls reduced from 139 → 11; user CPU is **1.06 ms/iter (30%)** vs **2.47 ms/iter (70%)** kernel + 8-file I/O.
- **`e2e_workspace_gate`**: `263.30M Ir` → **`134.76M Ir` (-48.8%)** — user CPU dropped from `5.36 ms` → **`2.00 ms/iter` (4.4%)**; 95.6% of wall time is kernel + 9 durable `fsync()`s (2 redundant ephemeral `.cli-anything.lock` `fsync()`s eliminated).

---

## 3. Accepted Optimizations & Algorithm Analysis

| Subsystem | Change | Algorithm / Technique | Complexity / Impact |
|---|---|---|---|
| `Cargo.toml` | `[profile.release]` `opt-level = "s"` → `opt-level = 3`; dropped unused `oxc_ast_visit` | Auto-vectorization (AVX2), aggressive inlining, loop unrolling | 15–30% across CPU-bound paths |
| `cli-anything-wire/src/diff.rs` | `memchr`-accelerated byte validators for UUID/ISO-8601; global `CUSTOM_PATTERN_CACHE` with `memmem` literal fast-path; lockstep `serde_json::Object` zip; zero-alloc `AsciiCi` header keys | Zero-regex byte validation + O(N) lockstep comparison | **33.0× faster** vs `v0.6.0` (`-95.5% Ir`) |
| `cli-anything-wire/src/redact.rs` | Replaced all 11 `Regex`/`RegexSet` passes with 4 runtime-AVX2 `memchr3` scans + hand-written byte validators; 32-byte SIMD-vectorizable `needs_control_strip`; zero-copy control-strip proof in `scan_for_unredacted_secrets`; single-pass `shorten_home_prefix_cow` | Runtime-AVX2 `memchr3` + 32B bitwise SIMD + zero-copy evasion proof | **16.4× faster** (`431 MB/s`, `-94.1% Ir`) |
| `cli-anything-wire/src/symbolic.rs` | Stack-allocated `[f64; N]` and `[u8; 64]` `sha256_hex_bytes`; borrowed `&str` extraction; skip URL/source work when targets empty | Zero-heap stack buffers + early pruning | **116× faster** (`186M fields/s`) |
| `cli-anything-wire/src/har.rs` | Reused `locator_buf`/`material_buf`, in-place ASCII case folding, `memrchr` extension length dispatch | Zero-alloc per-entry reuse | Cuts `e2e_workspace_gate` HAR parse |
| `cli-anything-inspect/src/{desktop,mobile}.rs` | AVX2 `memchr(b'/')` jump-scan + branchless 8-byte SWAR `expand_printable_ascii_bounds` + 16-slot direct-mapped stack cache; AVX2 `memchr3` auth scanner; AVX2 `memchr(0x0c)` PyInstaller scan; zero-copy DEX/Hermes string streaming | Runtime-AVX2 jump scanning + SWAR + direct-mapped cache | **9.60× faster** (`1.28 GB/s`, `-89.1% Ir`) |
| `cli-anything-inspect/src/{js_ast,js_shapes,web_frontend,lib}.rs` | Fused `js_ast` + `js_shapes` single direct AST walk with lazy local bindings & pooled `VarMap`; replaced `AhoCorasickKind::DFA` with runtime-AVX2 `memchr`/`memmem`; reused buffers in `ShapeCollector::finish` | Single-pass AST fusion + lazy eval + AVX2 `memchr3` | **2.60× faster** (`30.0 MB/s`, `-59.8% Ir`) |
| `cli-anything-ir/src/{lib,export,clispec}.rs` & `cli-anything-codegen/src/{lib,codegen,skill}.rs` | Direct zero-overhead `render_clispec_json_pretty` and `render_opencli_json_pretty`; zero-copy borrowed `CmdNode`/`FieldBinding` + reused `bindings_buf`; direct `push_str` codegen; `enrich_clispec_in_place`; leaf-only `create_dir_all` | Direct serialization + borrowed IR + pre-sized buffers | **`-73.5% Ir`** (`generate_workspace_artifacts` `-79.2% Ir`) |
| `cli-anything-engine/src/{safefile,gate,workspace}.rs` | Removed redundant `fsync` on ephemeral `.cli-anything.lock` (all 9 durable artifact `fsync`s preserved); single-pass `FileCache` across all 5 gates; zero-alloc `IgnoredAny` JSON validation | Redundant syscall/I/O elimination | **`-48.8% Ir`**, user CPU `5.36 → 2.00 ms` |
| `apps/cli-anything/src/main.rs` | Zero-clap fast-path for `--version`/`-V` | Skip 35-subcommand clap tree construction | Cuts `--version` startup overhead |

---

## 4. Verified Floor Analysis (`v0.7.0`)

Every core benchmark has been profiled with Callgrind (`--inclusive=yes`) and `strace -c -w` and verified at its hardware, external-crate, or kernel I/O floor under `#![forbid(unsafe_code)]`:

- **`wire_diff` (`0.0098 ms`, `3.43M Ir`)**: Bounded by AVX2 `memcmp` and 16-byte ASCII case-insensitive chunk comparisons (**hardware floor**).
- **`wire_symbolic` (`0.0002 ms`, `186M fields/s`)**: Stack-only execution with zero heap allocations (**hardware floor**).
- **`wire_redact_scan` (`0.232 ms`, `431 MB/s`, `40.10M Ir`)**: `14.3 Ir/byte` across 3 full-buffer passes; >56% in raw AVX2 `memchr3` and 32-byte SIMD control-char checks (**AVX2 floor**).
- **`inspect_native_elf` (`0.784 ms`, `1.28 GB/s`, `99.90M Ir`)**: `5.88 Ir/byte` on a dense synthetic fixture (>2 GB/s on real binaries); empirical evaluation of `memchr3` (`117M Ir`) and `aho-corasick` (`750M Ir`) confirmed runtime-AVX2 `memchr`/`memmem` is the optimal safe-Rust primitive (**safe-Rust AVX2 floor**).
- **`inspect_js_bundle` (`6.676 ms`, `30.0 MB/s`, `683.55M Ir`)**: Raw `oxc_parser::Parser::parse` accounts for **52.11%** (`356.21M Ir`) of total instructions (**external crate floor**).
- **`codegen_and_lint` (`3.369 ms`, `106.55M Ir`)**: User CPU is **1.06 ms/iter (30%)** vs **2.47 ms/iter (70%)** kernel + 8-file (`~544 KB`) filesystem writes (**kernel I/O floor**).
- **`e2e_workspace_gate` (`43.435 ms`, `134.76M Ir`)**: User CPU is **2.00 ms/iter (4.4%)** vs **95.6%** kernel + 9 durable `fsync()`s required by workspace durability policy (**durable-`fsync` floor**).

---

## 5. Verification

Full `cargo xtask ci && cargo xtask sbom`: `layers`, `secrets`, `env-surface`, `deps`, `docs-check`, `clippy --workspace --all-targets -- -D warnings`, all unit/integration/fuzz tests, `schemas` (`100/100`), `contracts` (35 command paths / 27 top-level commands), two-tree byte-identical `repro-check` (`20/20`), `selftest` (`9/9`), and `score --binary` (`100/100`).

