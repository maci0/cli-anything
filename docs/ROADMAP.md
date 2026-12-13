# `cli-anything` Implementation Roadmap

> Milestones are tracked with explicit status (`Done`, `In Progress`, `Planned`). Nothing is marked `[x]` until implemented and verified by tests and `cargo xtask ci`. Core pipeline stages follow the **Determinism-First Mandate** (100% pure deterministic Rust; zero LLM required for core synthesis, codegen, replay, diff, scoring, linting, eval, or gates).

## R0 — Architecture, PRDs & Core Workspace Foundation (`Done`)
- [x] Deep ecosystem research (`rea`, `craft-anything`, `rust-anything`, `CLI-Anything`, `CLI-Anything-WEB`, `maci0/gauntlet`, `clig.dev`, `clispec` v0.2/v0.3, `usage`, OpenCLI, `agentskills.io`).
- [x] Extensive PRDs (`PRD-00` through `PRD-05`), `ARCHITECTURE.md`, `BRAINSTORM-WHAT-YOU-ARE-MISSING.md`, and `docs/research/GAUNTLET-STANDARDS.md`.
- [x] Layered pure-Rust workspace (`L0–L5` + `xtask`) with `unsafe_code = "forbid"`, denied `unwrap_used`/`expect_used`/`panic`, and `cargo xtask layers` DAG enforcement.
- [x] `L0` `cli-anything-evidence`: content-addressed Evidence ledger, confidence/coverage/residual unknowns, result-budget summarizer, `ToolError` + disjoint `ErrorKind` exit-code mapping (`2..=13`, reserving `1` for outcomes).
- [x] `L0` `cli-anything-ir`: `WireExchange` IR (ordered headers, transport metadata, body variants), `TargetSpec` IR, `clispec` v0.3 schema model + full 3-layer conformance validator, `usage.kdl` & `opencli.json` renderers.
- [x] `L1` `cli-anything-wire`: HAR 1.2 importer, deterministic pre-disk secret scrubber, normalizer pipeline (`timestamps`, `uuids`, `volatile-headers`, `key-order`, custom regex), byte & semantic wire diff engine, cassette digest lockfile (`cases.json`), offline local HTTP replay server, drift classifier, mutation `selftest`.
- [x] `L1` `cli-anything-inspect`: pure-Rust target classifier, HAR -> `TargetSpec` synthesizer (path parameterization, schema merging, auth detection, pagination/effects/cardinality inference), OpenAPI 3.x & GraphQL SDL inspectors, JS static endpoint scanner, APK/IPA/Desktop manifest inspection with `CleanRoom` vs `AuthorizedDeep` policy guards.
- [x] `L2` `cli-anything-codegen`: pure-Rust deterministic compiler emitting a compilable `clig` + `clispec` v0.3 Rust CLI crate (`clap` 4) + ultra-terse `SKILL.md` (`<= 200` words) + `usage.kdl` + `opencli.json` + offline conformance tests + `skill-lint` budget verifier.
- [x] `L3–L5` `cli-anything-engine`, `cli-anything-mcp` (scoped JSON-RPC stdio server), dogfooded `apps/cli-anything` binary, and `xtask` governance (`layers`, `schemas`, `secrets`, `ci`).

## R1 — Live Capture Proxy, Packet/Stream Recording & Crash-Safe State (`In Progress`)
- [x] Pure-Rust HTTP/1.1 dev capture proxy (`CaptureProxy` with gzip/deflate decoding, SSE frame capture, pre-storage `Redactor` scrubbing) and double-run wildcard detection (`detect_double_run_wildcards`).
- [x] Pure-Rust PCAP/PCAPNG ingestion (`parse_pcap_bytes` + `cli-anything capture pcap`) and WHATWG SSE / RFC 6455 WebSocket frame codecs (`parse_sse_frames`, `decode_ws_frame`, SSE streaming in `ReplayServer`).
- [x] Web hydration extraction (`__NEXT_DATA__`, JSON-LD, inline routes in `cli-anything-inspect`) and cookie/CSRF/JSON dataflow taint analysis (`analyze_dataflow_taint`).
- [x] Gauntlet-grade state resilience: `safefile` (`atomic_write_checked` refusing symlinks/FIFOs with `0o600`), RAII workspace lockfiles (`.cli-anything.lock`), and bounded (`<= 1 MiB`) crash-resumable JSONL checkpoints (`state/checkpoints.jsonl`).
- [ ] Built-in HTTP/2 MITM proxy with user-trusted `rcgen` dev CA and live Chrome DevTools Protocol (CDP) guided browser recording (`cli-anything capture browser`).

## R2 — Deep Protocol Fidelity, Binary Formats & Deterministic Simulation Seams (`In Progress`)
- [x] Pure-Rust Protobuf wire codec, gRPC framing (`decode_grpc_frame`/`encode_grpc_frame`), and `FileDescriptorSet` inspection (`inspect_file_descriptor_set`).
- [x] GraphQL SDL synthesizer (Query/Mutation/Subscription, Relay Connection/PageInfo cursor pagination) and APQ persisted-query manifest extraction (`parse_apq_manifest`).
- [x] Request signing (`hmac_sha256`, `sign_hmac_sha256_hex`, `sign_aws_sigv4_headers`) and declarative dataflow dependency extraction (`XSRF-TOKEN` -> `X-XSRF-TOKEN`).
- [x] Deterministic simulation seams in generated CLIs (`<CLI>_TEST_CLOCK` and `<CLI>_TEST_RNG_SEED` for `X-Request-Id`, `Idempotency-Key`, and rate-limit cooldown timestamps).
- [ ] HTTP/2 pseudo-header & `SETTINGS` framing preservation, live HTTP/3 (`h3`/`quinn`) transport support, and MessagePack/CBOR body codecs.

## R3 — Pure-Rust Mobile & Desktop Providers (`In Progress`)
- [x] Pure-Rust deterministic Android APK inspector (ZIP reader + binary AXML `ResStringPool`, embedded `.proto`/XML/JSON route extraction, `AuthorizedDeep` enforced).
- [x] Pure-Rust deterministic iOS IPA inspector (`Info.plist` bundle ID, URL schemes, ATS domains, route extraction, `AuthorizedDeep` enforced).
- [x] Desktop lift adapters: Electron `.asar` Chromium Pickle archive inspector (`ipcMain`/`ipcRenderer` + API routes, `AuthorizedDeep` enforced), Linux D-Bus XML introspection (`synthesize_from_dbus_xml`), and macOS `.sdef` XML (`synthesize_from_sdef_xml`).
- [ ] Live ADB debug-proxy Android device attachment, live macOS Simulator (`simctl`) debug-proxy attachment, live `oxc_parser` JS AST lifting, live `zbus` D-Bus daemon introspection, and Windows Named Pipes adapters.

## R4 — Runtime Scorer, Gauntlet Hardening, Drift & Shadow Mode (`In Progress`)
- [x] Full runtime black-box prober (`cli-anything score --binary <path>`): probes live binary in isolated temp `HOME`, checks `schema` validity & zero-disk-write purity, `--help` discoverability, piped `-o text` ANSI stripping, structured JSON error envelope & exit-code parity, and `opaque` byte invariance; enforced in `cargo xtask ci`.
- [x] Hardened redaction & generated-CLI resilience: ANSI CSI & control-char stripped secret scan defeating token-join evasion, global `--max-bytes` spill-to-`0o600`-temp-file, `auth login --token-stdin`/`logout`/`profiles` (`0o600` atomic store + `.auth.lock`), cross-process 429 `Retry-After` cooldown cache, and embedded `<cli> mcp-serve`.
- [x] Wire drift classification (`cli-anything drift`), read-only shadow comparison (`cli-anything shadow` refusing non-`GET`/`HEAD`/`OPTIONS` upfront with `policy_denied`), and planted-fault `selftest`.
- [ ] Bidirectional CLI contract snapshots (`xtask contracts`), static AST `xtask env-surface` audit, and full stateful `--chaos` fault-injection replay matrix (mid-flow `401` single-flight refresh race, truncated streams).

## R5 — Bounded Refinement, Cross-Agent Setup & Skill Eval Harness (`In Progress`)
- [x] Iterative coverage refinement (`cli-anything refine` via `fuse_specs` trusting wire over spec, persistent `rules.jsonl` via `rules add`/`rules list`, explicit human waivers via `obligations waive`, and compact `TASK.md` handoff).
- [x] Offline deterministic `cli-anything skill-eval` harness + `SKL011` (destructive safety & secret-in-argv) & `SKL012` (prose sentence density) lint rules + cross-agent `cli-anything setup` installer (`claude-code`, `codex`, `gemini`, `opencode`, `cursor`, `npx-skills`).
- [ ] External ACP / Claude Code agent loop (`cli-anything refine --agent <cmd>`) and strict opt-in OTLP/Prometheus telemetry module.

## R6 — Plugin Contract, Distribution Emitters, CycloneDX SBOM & Registry (`In Progress`)
- [x] WASM Component Model WIT contract (`wit/cli-anything-plugin.wit` defining `protocol-decoder`, `target-extractor`, `gate-check`) and workspace plugin manifest registry (`cli-anything plugins list` with `consent = true` default and SHA-256 verification).
- [x] Zero-dependency CycloneDX 1.5 SBOM (`cargo xtask sbom` -> `target/sbom.cdx.json`) and deterministic `cli-anything dist` emitters (`release.yml` with SHA-pinned actions & `checksums.txt`, Homebrew `.rb`, `mise.toml`, `sbom.cdx.json`, `registry-entry.json`).
- [ ] Live `wasmtime` WASM Component Model execution runtime (fuel + `256 MiB` memory cap), two-tree reproducible release CI verification, and automated `registry.json` publishing.
