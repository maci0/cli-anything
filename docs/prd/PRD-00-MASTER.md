# PRD-00: `cli-anything` Master Product Requirements Document

| Field | Value |
| :--- | :--- |
| **Document ID** | `PRD-00` |
| **Status** | Draft v1.0 |
| **Owner** | `cli-anything` Core Architecture |
| **Target Language** | Rust (Edition 2024, MSRV 1.100+) |
| **Primary Standards** | [`clig.dev`](https://clig.dev/), [`clispec.dev`](https://clispec.dev/) v0.3 (and v0.2 export), [`maci0/gauntlet`](../research/GAUNTLET-STANDARDS.md) CLI/security/supply-chain standards, [`jdx/usage`](https://usage.jdx.dev/), OpenCLI, [`agentskills.io`](https://agentskills.io/), MCP 2025/2026 |

---

## 1. Executive Summary & Vision

Modern software is built for human eyes and mouse clicks — web SPAs, iOS/Android mobile apps, and desktop GUIs — while AI coding and autonomous agents operate fastest, cheapest, and most reliably through deterministic command-line interfaces. Existing approaches either force agents through brittle pixel/DOM browser automation (slow, high-token, flaky), or generate ad-hoc wrapper scripts that break on real wire semantics, dump unbounded JSON blobs into agent context windows, hang on interactive prompts, and ship bloated documentation that wastes thousands of tokens.

**`cli-anything`** is a determinism-first, pure-Rust compiler, protocol-analysis workbench, and verification harness that transforms any **authorized** website, mobile app (iOS/Android), desktop application, or API specification into:
1. A **single, fast, native Rust CLI binary** strictly compliant with `clig.dev`, `clispec.dev` v0.3, and [`maci0/gauntlet` standards](../research/GAUNTLET-STANDARDS.md) (structured output, zero-auth runtime schema introspection, pre-parse JSON stderr envelopes, clean stdout/stderr separation, non-interactive and `NO_TUI` safety, safe retries/idempotency, bounded NDJSON/stdout, zero ambient telemetry).
2. **100% wire-compatible protocol execution** verified down to the HTTP version, frame, ordered header, query encoding, compression, binary payload, streaming frame, and auth lifecycle levels — proved by deterministic redacted cassettes, local replay servers, differential wire diffing, and planted-fault mutation `selftest`ing.
3. An **ultra-terse, token-budgeted Agent Skill (`SKILL.md`)** written in the fewest words possible (`<= 200` words / `<= 450` tokens) paired with progressive disclosure (`<cli> schema <cmd>` + `references/`).
4. An **embedded MCP stdio server (`<cli> mcp-serve`)**, shell completions, `usage.kdl` / `opencli.json` specs, and automated CI drift monitoring.

### 1.1 The Determinism-First Mandate & 3-Tier Resolution Hierarchy

As much of `cli-anything` as humanly possible MUST be **100% deterministic pure Rust** with zero LLM calls, zero API keys, and zero network access in the core pipeline, organized as a strict **3-Tier Resolution Hierarchy (`Deterministic -> Symbolic Regression -> Bounded Agents`)**:
- **Tier 1 — Pure Deterministic Engines (Zero LLM)**: HAR/PCAP/OpenAPI/GraphQL/Protobuf parsing, protocol framing, route parameterization, schema generalization, auth state-machine synthesis, static AST (`oxc_parser`) and mobile/desktop package extraction, Rust CLI codegen, `SKILL.md` / `usage.kdl` / `opencli.json` generation, secret/control-char redaction, offline replay, wire diffing, `clispec` conformance scoring, `skill-lint`, drift classification, crash-resumable JSONL checkpointing, cross-platform locking, planted-fault `selftest`, and all 5 verification gates.
- **Tier 2 — Deterministic Symbolic Regression (`cli-anything-wire::symbolic`, Zero LLM)**: Pure-Rust Occam's-razor symbolic recovery for numeric formulas (pagination offsets, exponential backoff curves, quadratic/window scaling) and string/cryptographic transforms (cookie-to-header propagation, affix/Bearer wrapping, case, Base64/Base64URL, SHA-256 hex) verified on 100% of captured cases. Unexplainable patterns return `None` to escalate honestly.
- **Tier 3 — Bounded Coding Agents (`cli-anything refine --agent <cmd> --rounds N`)**: Invoked ONLY when Tiers 1 & 2 leave unresolved `ResidualUnknown`s (custom RPC codecs, tailored text-table ergonomics, proprietary persisted desktop formats), runs in isolated worktrees/process groups, and MUST pass every Tier 1 deterministic verification gate. Agents may NEVER weaken, bypass, or redefine a gate or self-waive obligations.
- **Simulation & Build Determinism**: Core crates separate pure logic from injectable clock, seeded test/replay RNG (preserving OS CSPRNG for production auth), and I/O ports; ordered collections (`BTreeMap`, `Vec`) eliminate hash-order nondeterminism; `version` publishes `build_mode` beside the version string; release builds verify two-tree reproducibility.

---

## 2. Target Personas & Jobs-to-be-Done

| Persona | Primary Goal | Pain Today | Success with `cli-anything` |
| :--- | :--- | :--- | :--- |
| **AI Agent Developer / Power User** | Give Claude Code, Codex, Gemini CLI, or custom agents reliable access to apps lacking official CLIs. | Fragile browser automation, massive MCP tool-schema context bloat, hand-rolled scripts breaking on auth refresh. | Runs `cli-anything` once against a captured session/spec, gets a verified Rust binary + 150-word `SKILL.md` that works deterministically in pipelines. |
| **Platform / Internal Tools Engineer** | Turn internal web dashboards, mobile backends, or legacy desktop apps into composable CLIs for humans and CI. | Internal apps have undocumented BFF APIs, inconsistent pagination, no OpenAPI spec, and subtle header/cookie quirks. | Captures authorized staging traffic, generates a versioned, wire-tested Rust CLI with `clispec` conformance and weekly CI drift detection. |
| **Protocol & Interoperability Researcher** | Document, archive, and verify the exact wire behavior of software they own or are authorized to inspect. | Manual HAR/PCAP diffing, undocumented binary protobufs, non-reproducible fixtures leaking live tokens. | Uses the content-addressed Evidence Ledger, automatic secret redaction, double-run noise detection, and offline replay harness. |
| **Autonomous Agent (Direct Consumer)** | Discover and safely execute tools with minimal tokens and zero hangs. | Parsing verbose `--help`, silently truncated 500 KB JSON dumps, hanging confirmation prompts, blind retries duplicating writes. | Reads a 150-word `SKILL.md`, queries `<cli> schema <subpath>`, runs `--dry-run`, passes `--idempotency-key`, pipes `-o ndjson` or `-o toon`. |

---

## 3. Scope, Non-Goals & Responsible-Use Policy

### 3.1 In Scope
- **Input Targets**:
  - Web applications (HAR 1.2 exports, Chrome DevTools Protocol / Playwright capture, JS/TS bundle static extraction, SSR/RSC/GraphQL/REST/gRPC-Web/RPC/SSE/WebSocket).
  - Mobile applications (authorized/owned Android APKs, DEX/manifest/resource/protobuf inspection, ADB/emulator debug-proxy capture; authorized/owned iOS IPAs, Info.plist/Entitlements/KeyedArchive/Simulator debug-proxy capture).
  - Desktop applications (Electron `.asar`, local loopback HTTP/WS APIs, OS IPC bridges — D-Bus, AppleScript/JXA, Windows COM/Named Pipes — persisted file-format lifts, existing CLI wrappers).
  - Formal specifications (OpenAPI 3.0/3.1, Swagger 2.0, GraphQL SDL/introspection, `.proto` / `FileDescriptorSet` / gRPC reflection, AsyncAPI, MCP schemas).
- **Outputs**: Standalone Rust CLI crates (`clap` 4), embedded MCP stdio server, `clispec` v0.3 (+ optional v0.2), `usage.kdl`, `opencli.json`, minimal-word `SKILL.md`, redacted replay cassettes, contract snapshot tests, CI workflows (`tests.yml`, `drift.yml`, checksummed `release.yml`).
- **Verification**: Offline wire replay, byte/semantic wire diffing, `clispec` conformance scoring, bidirectional contract snapshots, static env-var surface audits, `skill-lint` budget verification, planted-fault mutation `selftest`, CI drift detection, deterministic 5-gate pipeline.

### 3.2 Explicit Non-Goals & Hard Safety Boundaries
`cli-anything` is strictly for **authorized interoperability, internal tooling, lawful research, education, and software you own or have permission to analyze**. It **WILL NOT** implement or support:
- CAPTCHA, Turnstile, proof-of-work, or anti-bot challenge solving/bypassing.
- DRM, copy-protection, paywall, or license-check circumvention.
- Hardware/device attestation spoofing (Apple App Attest / DeviceCheck, Google Play Integrity / SafetyNet).
- SSL-pinning bypass injection, root/jailbreak detection evasion, or binary patching against third-party protected apps.
- Unauthorized credential harvesting, session hijacking, or binary vulnerability exploitation.

**Policy Enforcement**:
- Default mode is **`CleanRoom`** (specs, user-provided HARs, public API observation, explicit output contracts).
- **`AuthorizedDeep`** requires explicit opt-in (`--policy authorized-deep`) and records an authorization attestation in `cli-anything.toml`.
- Both `cli-anything` and all generated CLIs fail cleanly on bot walls, DRM, or attestation challenges using typed `clispec` errors (`bot_challenge_required`, `attestation_unsupported`, `policy_denied`, `auth`).

### 3.3 Privacy & Zero Ambient Telemetry (Adopted from `maci0/gauntlet`)
- **Zero telemetry by default**: Neither `cli-anything` nor any generated CLI makes unsolicited outbound telemetry connections or silently defaults OTLP endpoints to `localhost`.
- **Identity scrubbing**: Persisted journals, audit logs, and JSON exports shorten `$HOME` to `~/`, redact `user@host` / emails, strip URL userinfo, and sanitize control characters before redaction.
- **Strict opt-in observability**: When a user explicitly enables OTLP/Prometheus export, unsupported `OTEL_*` variables and clear-text auth headers to non-loopback hosts fail loudly at startup, secrets print only as `(set)` in `doctor`, and metric series stay identity-free ("measure or say nothing").

---

## 4. End-to-End User Journeys

### Journey A: Web App HAR/Capture -> Verified Rust CLI + Minimal Skill
1. User initializes workspace: `cli-anything init acme --target https://app.acme.internal --kind web`
2. User captures authorized traffic via built-in local proxy or imports a browser HAR: `cli-anything capture import acme ./session.har` (secrets scrubbed automatically before disk write; double-run identifies volatile fields).
3. `cli-anything synthesize acme` deterministically builds `TargetSpec` IR (zero LLM): groups routes into `<resource> <verb>`, infers auth flow, pagination cursors, idempotency, effects, cardinality, and residual unknowns.
4. `cli-anything generate acme` deterministically emits a standalone Rust crate, `clispec.v0.3.json`, `usage.kdl`, `SKILL.md` (`<= 200` words), contract snapshot tests, and wire-cassette tests.
5. `cli-anything gate acme` compiles the generated CLI, runs offline wire replay & byte/semantic diff, runs `clispec` conformance scorer (`100/100`), runs `skill-lint`, and runs planted-fault `selftest`.
6. User installs binary (`cargo install --path generated/`) and skill (`cli-anything setup --client claude-code`).

### Journey B: Authorized Mobile App (Android/iOS) -> Wire-Faithful CLI
1. User runs `cli-anything init shop-mobile --target ./app-debug.apk --kind android --policy authorized-deep`.
2. `cli-anything inspect shop-mobile` deterministically extracts `AndroidManifest.xml`, `network_security_config.xml`, embedded `.proto` descriptors (`FileDescriptorSet`), API base URLs, and auth endpoints — all recorded in `evidence/ledger.jsonl`.
3. User records flows on a local debug emulator routed through `cli-anything capture proxy --listen 127.0.0.1:8899`.
4. `cli-anything synthesize` correlates Protobuf descriptors with captured binary gRPC/HTTP2 frames, producing a strongly typed Rust CLI using `prost`/`hyper` with exact HTTP/2 header/frame fidelity.

### Journey C: Desktop App (Non-HTTP) -> Agent-Native CLI
1. User points `cli-anything` at an Electron app, D-Bus service, macOS AppleScriptable app, or persisted-format editor.
2. `cli-anything inspect` identifies the clean adapter strategy (loopback API / OS IPC / persisted format / backend CLI).
3. Generated Rust CLI wraps the real app backend cleanly with transactional file locking, `--dry-run`, and optional `preview-bundle/v1` snapshots.

### Journey D: Continuous Lifecycle (`refine` & `drift`)
1. Weekly CI runs `cli-anything drift acme`.
2. Upstream adds a field or renames a response key -> `drift` classifies `upstream_changed`, opens a report, and exits with declared outcome code `1` (not an error!).
3. Engineer runs `cli-anything refine acme --capture new-trace.har` -> updates IR while preserving `rules.jsonl` and `obligations.toml`, re-runs `gate`, and ships a clean semver release.

---

## 5. Product Requirements Matrix (Sub-PRD Index)

| PRD | Scope | Key Acceptance Criteria |
| :--- | :--- | :--- |
| **[PRD-01](PRD-01-TARGET-INGESTION-AND-DISCOVERY.md)** | Target Ingestion, Multi-Platform Discovery & Auth Modeling | Pure-Rust deterministic discovery for Web, Android, iOS, Desktop, and specs; guarded untrusted opens (`O_NOFOLLOW\|O_NONBLOCK\|O_CLOEXEC`) & bounded walks; Evidence Ledger with explicit `ResidualUnknown`s; detects 8+ auth patterns. |
| **[PRD-02](PRD-02-WIRE-FIDELITY-REPLAY-AND-TESTING.md)** | Wire Compatibility, Redaction, Replay, Diff, Shadow, Drift & Selftest | Preserves HTTP/1.1/2/3, ordered headers, query encoding, multipart, compression, protobuf, SSE/WS; 0 secret/control-char-join leaks; DST seams; crash-resumable checkpoints & cross-platform locks; offline replay; planted-fault `selftest` catches 100% of faults. |
| **[PRD-03](PRD-03-CLI-STANDARDS-AND-CODEGEN.md)** | `clig` + `clispec` v0.3 + Gauntlet Contracts + `usage` + OpenCLI + Rust Codegen | 100% deterministic pure-Rust codegen; passes `clispec` v0.3 + Gauntlet contract snapshots (`100/100`), pre-parse JSON stderr envelopes, bounded NDJSON, `NO_TUI`/accessibility guards, static env-var audit, zero ambient telemetry, `unsafe_code="forbid"`, keyring auth, `mcp-serve`. |
| **[PRD-04](PRD-04-AGENT-SKILLS-AND-TOKEN-ECONOMY.md)** | Minimal-Word `SKILL.md` Compiler, Token Linter & Agent Evals | Deterministic `SKILL.md` <= 200 words / <= 450 tokens; passes `SKL001–SKL012` (trigger quality, zero flag duplication, executable recipes, autonomous safety, density/anti-slop); `CLAUDE.md -> AGENTS.md` symlink discipline. |
| **[PRD-05](PRD-05-ORCHESTRATION-PLUGINS-AND-REGISTRY.md)** | Bounded Agent Orchestration (ACP), Review Gates, Plugins & Supply Chain | Zero-LLM core + strictly gate-bounded ACP refinement; 5 deterministic verification gates + optional Gauntlet 71-prompt advisory sets; WASM (`plugin.wit`) + MCP plugins; checksummed reproducible releases, CycloneDX 1.5 SBOM, SHA-pinned CI. |

---

## 6. Key Performance Indicators (KPIs)

| Metric | Target | Measurement |
| :--- | :--- | :--- |
| **Core Pipeline LLM Dependency** | `0` LLM calls / `0` API keys required for core pipeline | Offline sandboxed `cargo xtask ci` & `gate` |
| **Wire Fidelity Match Rate** | `100%` on normalized recorded cassettes | `cli-anything replay` + `diff` |
| **Planted-Fault & Mutation Catch Rate** | `100%` of planted wire/schema/skill/FIFO/pipe/redaction faults caught (`0` skipped gates) | `cli-anything selftest` + planted-fault suite |
| **`clispec` v0.3 + Gauntlet Contract Score** | `100 / 100` Core + Applicable Capability + golden contract snapshots | `cli-anything score <binary>` + `xtask contracts` |
| **Undocumented Environment Variables** | `0` reads outside docs/help/`.env.example`/allowlist | `cargo xtask env-surface` (AST scan) |
| **Generated `SKILL.md` Size** | `<= 200` words (`<= 450` tokens), `0` `SKL001–SKL012` errors | `cli-anything skill-lint` |
| **Secret, PII & Control-Char Leakage** | `0` unredacted tokens, cookies, URL userinfo, `$HOME`, or control-char-joined secrets | `cargo xtask secrets` + idempotent redaction suite |
| **Ambient Telemetry Connections** | `0` outbound connections when telemetry env vars are unset | `privacy_test` suite |
| **Generated CLI Cold Startup** | `< 15 ms` (`<cli> schema` / `--help`) | Benchmark on release binary (`build_mode=plain`) |
| **Generated Binary Size** | `< 8 MB` stripped release binary (HTTP/JSON CLI) | Release CI artifact check + SHA-256 `checksums.txt` + CycloneDX 1.5 SBOM |
| **Offline Determinism & Reproducibility** | `100%` offline test pass + byte-identical two-tree release builds | Sandboxed `cargo test` + `repro` build check |
