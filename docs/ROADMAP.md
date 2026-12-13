# `cli-anything` Implementation Roadmap

> Milestones are tracked with explicit status (`Done`, `In Progress`, `Planned`). Nothing is marked `Done` until verified by tests and `cargo xtask ci`. Core pipeline stages follow the **Determinism-First Mandate** (100% pure deterministic Rust; zero LLM required for core synthesis, codegen, replay, diff, scoring, linting, or gates).

## R0 — Architecture, PRDs & Core Workspace Foundation (`Done` in initial scaffold)
- [x] Deep ecosystem research (`rea`, `craft-anything`, `rust-anything`, `CLI-Anything`, `CLI-Anything-WEB`, `maci0/gauntlet`, `clig.dev`, `clispec` v0.2/v0.3, `usage`, OpenCLI, `agentskills.io`).
- [x] Extensive PRDs (`PRD-00` through `PRD-05`), `ARCHITECTURE.md`, `BRAINSTORM-WHAT-YOU-ARE-MISSING.md`, and `docs/research/GAUNTLET-STANDARDS.md`.
- [x] Layered pure-Rust workspace (`L0–L5` + `xtask`) with `unsafe_code = "forbid"`, denied `unwrap_used`/`expect_used`/`panic`, and `cargo xtask layers` DAG enforcement.
- [x] `L0` `cli-anything-evidence`: content-addressed Evidence ledger, confidence/coverage/residual unknowns, result-budget summarizer, `ToolError` + disjoint `ErrorKind` exit-code mapping (`2..=13`, reserving `1` for outcomes).
- [x] `L0` `cli-anything-ir`: `WireExchange` IR (ordered headers, transport metadata, body variants), `TargetSpec` IR, `clispec` v0.3 schema model + full 3-layer conformance validator, `usage.kdl` & `opencli.json` renderers.
- [x] `L1` `cli-anything-wire`: HAR 1.2 importer, deterministic pre-disk secret scrubber, normalizer pipeline (`timestamps`, `uuids`, `volatile-headers`, `key-order`, custom regex), byte & semantic wire diff engine, cassette digest lockfile (`cases.json`), offline local HTTP replay server, drift classifier, mutation `selftest`.
- [x] `L1` `cli-anything-inspect`: pure-Rust target classifier, HAR -> `TargetSpec` synthesizer (path parameterization, schema merging, auth detection, pagination/effects/cardinality inference), OpenAPI 3.x & GraphQL SDL inspectors, JS static endpoint scanner, APK/IPA/Desktop manifest inspection with `CleanRoom` vs `AuthorizedDeep` policy guards.
- [x] `L2` `cli-anything-codegen`: pure-Rust deterministic compiler emitting a compilable `clig` + `clispec` v0.3 Rust CLI crate (`clap` 4) + ultra-terse `SKILL.md` (`<= 200` words) + `usage.kdl` + `opencli.json` + offline conformance tests + `skill-lint` budget verifier.
- [x] `L3–L5` `cli-anything-engine`, `cli-anything-mcp` (scoped JSON-RPC stdio server), dogfooded `apps/cli-anything` binary, and `xtask` governance (`layers`, `schemas`, `secrets`, `ci`).

## R1 — Live Capture Proxy, Browser/CDP Recording & Crash-Safe State (`Planned`)
- [ ] Built-in pure-Rust HTTP/1.1 + HTTP/2 dev capture proxy (`hyper` + `rcgen` user-trusted dev CA) with real-time redaction, route-only access logs, and double-run wildcard detection.
- [ ] Chrome DevTools Protocol (CDP) guided browser capture (`cli-anything capture browser`) with live endpoint checkpointing and cookie/CSRF taint graph extraction.
- [ ] PCAP/pcapng ingestion (`L1`) and SSE / WebSocket frame-level cassette recording with bounded `1 MiB` NDJSON streaming (`ndjsonPendingMax`) and split-write byte invariance.
- [ ] Gauntlet-grade state & process resilience: `safefile` guarded regular-file opens (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat`), atomic temp+`fsync`+rename (`0o600`/`0o700`) crash-resumable JSONL checkpoints & date-sharded bounded run journals (`--keep-runs`), cross-platform `flock` + in-process realpath lock registry, and process-group subprocess isolation (`10s` `WaitGrace`, bounded capture `Writer`, absolute-only `PATH`).

## R2 — Deep Protocol Fidelity, Binary Formats & Deterministic Simulation Seams (`Planned`)
- [ ] HTTP/2 pseudo-header & `SETTINGS` framing preservation + HTTP/3 (`h3`/`quinn`) transport support.
- [ ] Deterministic pure-Rust Protobuf / `FileDescriptorSet` recovery, gRPC & gRPC-Web wire decoding/re-encoding (`prost-reflect`), MessagePack, and CBOR bodies.
- [ ] GraphQL APQ persisted-query manifest extraction & hash-rotation detection.
- [ ] Request signing (`HMAC-SHA256`, AWS SigV4) and declarative dataflow dependency extractors (`XSRF-TOKEN`, bootstrap HTML extractors).
- [ ] Deterministic simulation seams (`dst-review`): injectable central clock, single seeded test/replay RNG (never replacing OS CSPRNG in production auth), in-memory storage/network ports, and seeded double-run byte-for-byte replay checks.

## R3 — Pure-Rust Mobile & Desktop Providers (`Planned`)
- [ ] Pure-Rust deterministic Android APK inspector (AXML `AndroidManifest.xml`, `network_security_config.xml`, embedded `.proto`, Retrofit/Ktor route discovery) + ADB debug-proxy capture (bounded tree walks, guarded file opens, Unicode NFC slug normalization).
- [ ] Pure-Rust deterministic iOS IPA / `.app` inspector (`Info.plist`, binary plist, `NSKeyedArchive`, ATS, embedded schemas) + macOS Simulator debug-proxy capture.
- [ ] Desktop lift adapters: Electron `.asar` AST (`oxc_parser`), Linux D-Bus introspection (`zbus`), macOS `.sdef`/JXA, Windows Named Pipes, and persisted-format transactional lifts.

## R4 — Runtime Scorer, Gauntlet Contract & Planted-Fault Suite, Chaos Replay & Shadow Mode (`Planned`)
- [ ] Full runtime black-box prober inside `cli-anything score <binary>` (validates live stdout/stderr separation, TTY vs pipe, pre-parse `jsonRequested` error envelopes, `replaceExit` broken-pipe truthfulness, once-only write-failure reporting, non-TTY `--yes` & `NO_TUI` refusal, `opaque` byte invariance, exit code parity including `75` locked / `130` interrupted, staged `SIGINT`, `build_mode` beside `version`, and `±2^53`/duration schema default safety).
- [ ] Bidirectional CLI contract snapshots (`xtask contracts` + generated `tests/contract.rs`) pinning flags, commands, defaults, exit codes, and env vars against docs and `.env.example`, plus static AST `xtask env-surface` audit forbidding undocumented `std::env::var`/`var_os` reads.
- [ ] Hardened redaction & privacy suite: `argv` credential scrubbing (preserving `--token-budget`/`--max-tokens`), URL userinfo stripping, `$HOME`->`~/` & email export redaction, idempotent control-char-before-redaction join-bypass tests, and zero-ambient-telemetry tests.
- [ ] Expanded planted-fault `selftest` & executable runbooks: planted FIFO/symlink checkpoint & lockfile tests (never silently skipped), corrupt saturating handoffs, unbounded partial-line NDJSON, and idempotent two-pass backup/restore drills.
- [ ] Stateful sequence-matching replay server with `--chaos` fault injection (`429 Retry-After`, mid-flow `401` single-flight refresh race test, `503`, truncated streams), read-only `cli-anything shadow` sampler, and scheduled CI `cli-anything drift` GitHub Action templates.

## R5 — Bounded Agent Refinement, Strict Opt-In Telemetry & Skill Eval Harness (`Planned`)
- [ ] ACP & Claude Code orchestrator for optional `cli-anything refine --agent <cmd>` strictly bounded behind deterministic verification gates (isolated worktrees, per-dir locks, crash-resumable checkpoints, zero ability to weaken/skip gates or self-waive obligations) plus optional advisory passes aligned with `maci0/gauntlet`'s 71 review prompts.
- [ ] Strict opt-in OTLP/Prometheus telemetry module (zero default connections, no silent `localhost` default, fail-loud `OTEL_*` validation, TLS required for non-loopback auth headers, `(set)` secret masking, identity-free metrics, "measure or say nothing").
- [ ] Offline `cli-anything skill-eval` harness + `SKL011–SKL012` autonomous-safety & density/anti-slop checks + `cli-anything setup` installer (enforcing `CLAUDE.md -> AGENTS.md` symlink discipline).

## R6 — Sandboxed Plugins, Checksummed Reproducible Releases, SBOM & Registry (`Planned`)
- [ ] Sandboxed WASM Component Model plugins (`wit/cli-anything-plugin.wit`, `wasmtime`, fuel + `256 MiB` cap) and explicit-consent external MCP provider plugins with SHA-256 pinned installers.
- [ ] Supply-chain & release discipline: constant-time SHA-256 `checksums.txt` verification for installs/self-updates, two-tree reproducible build check, zero-dependency CycloneDX 1.5 SBOM from linked build metadata, `xtask deps` (direct-dep containment, unused-dep & SPDX license allowlist), 40-char SHA-pinned GitHub Actions, exact tool pins + `--ignore-scripts`, Dependabot grouped minor/patch + separate major bumps, and `CHANGELOG.md` + tag-ancestry release gates.
- [ ] `cargo-dist` release templates, Homebrew/`mise` emitters, living `THREAT_MODEL.md` pointer verifier, and `registry.json` publishing for agent CLI hubs.
