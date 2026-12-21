# `cli-anything` System Architecture

## 1. Architectural Philosophy

`cli-anything` is a **determinism-first, pure-Rust layered protocol-to-CLI compiler and verification engine** designed around six invariants synthesized from `maci0/gauntlet`, `craft-anything`, `rust-anything`, `rea`, `CLI-Anything`, and `clispec`:

1. **Determinism-First Pure-Rust Core & 3-Tier Resolution Hierarchy**: Protocol recovery follows a strict **3-Tier Resolution Hierarchy (`Deterministic -> Symbolic Regression -> Bounded Agents`)**:
   - **Tier 1 — Pure Deterministic Engines**: Parsing, protocol framing, route/schema/auth synthesis, AST and package extraction, Rust codegen, `SKILL.md` compilation, offline replay, wire diffing, scoring, `skill-lint`, drift detection, checkpointing, locking, and verification gates—100% pure Rust with zero LLM calls and zero network access.
   - **Tier 2 — Deterministic Symbolic Regression (`cli-anything-wire::symbolic`)**: Pure-Rust Occam's-razor symbolic recovery for numeric formulas (pagination offsets, backoff curves, window/timestamp scaling) and string/cryptographic transforms (affix wrapping, case, Base64/Base64URL, SHA-256 hex) verified on 100% of captured cases with zero LLM calls. Unexplainable observations return `None` rather than guessing.
   - **Tier 3 — Bounded Coding Agents (`refine --agent --rounds N`)**: Invoked ONLY when Tiers 1 & 2 leave unresolved `ResidualUnknown`s, strictly bounded in isolated worktrees/process groups and always gated by Tier 1 verifiers that agents cannot weaken or waive. Core types separate deterministic logic from clock, RNG, and I/O seams so seeded runs replay byte-for-byte.
2. **Evidence First, Code Second**: Every endpoint, header, cookie, auth transition, and schema field in a generated CLI traces back to immutable `EvidenceRecord` entries with provenance, confidence score, and explicit `ResidualUnknown`s. Hallucinated endpoints fail the fidelity gate.
3. **Wire-Level Determinism**: Wire compatibility is verified mechanically against recorded cassettes at the HTTP frame, header-order, encoding, and payload serialization levels—never visually eyeballed.
4. **One IR, Four Artifacts**: A single canonical `TargetSpec` Intermediate Representation compiles deterministically into:
   - a standalone `clig` + `clispec` v0.3 + Gauntlet-hardened Rust binary (`clap` 4),
   - an embedded MCP stdio server (`<cli> mcp-serve`),
   - companion specs (`clispec` v0.3 JSON, `usage.kdl`, `opencli.json`, shell completions),
   - an ultra-terse, token-budgeted `SKILL.md` + progressive-disclosure references.
5. **Strict Layering, Contract Pinning & Supply-Chain Governance**: Enforced via `cargo xtask layers`, `cargo xtask secrets`, `cargo xtask schemas`, `unsafe_code = "forbid"`, bidirectional CLI contract snapshots, static env-var surface audits, zero-telemetry privacy defaults, and checksummed reproducible builds ([Gauntlet Standards](research/GAUNTLET-STANDARDS.md)).
6. **Explicit Authorization & Security Boundaries**: `cli-anything` enforces `CleanRoom` vs `AuthorizedDeep` policy modes at the engine dispatch layer and explicitly refuses DRM circumvention, CAPTCHA/anti-bot bypasses, device-attestation spoofing, SSL-pinning bypasses, or credential theft.

---

## 2. Layered Workspace Architecture (L0–L5)

Dependencies flow strictly downward (`L_n` may only depend on `L_m` where `m < n`). `cargo xtask layers` mechanically enforces this DAG in CI.

```mermaid
flowchart TD
    L5["L5: apps/cli-anything<br/>(Dogfooded clig + clispec v0.3 CLI)"]
    L4["L4: cli-anything-mcp<br/>(Scoped MCP stdio server & budget paging)"]
    L3["L3: cli-anything-engine<br/>(ToolSpec registry, PolicyMode, Session, Gates, Obligations, Rules)"]
    L2["L2: cli-anything-codegen<br/>(Rust CLI compiler, SKILL.md compiler, skill-lint, usage/OpenCLI)"]
    L1A["L1: cli-anything-wire<br/>(HAR/PCAP/Cassette, Redactor, Normalizers, Wire Diff, Replay Server, Drift, Selftest)"]
    L1B["L1: cli-anything-inspect<br/>(Target Router, Web/Mobile/Desktop Providers, Auth Graph, Static Extractors)"]
    L0A["L0: cli-anything-evidence<br/>(Evidence Ledger, Confidence, Unknowns, Budget Pager, ToolError)"]
    L0B["L0: cli-anything-ir<br/>(WireExchange IR, TargetSpec IR, clispec v0.3 Schema + Validator)"]

    L5 --> L4
    L5 --> L3
    L5 --> L2
    L5 --> L1A
    L5 --> L1B
    L5 --> L0B
    L5 --> L0A
    L4 --> L3
    L4 --> L0A
    L3 --> L2
    L3 --> L1A
    L3 --> L1B
    L3 --> L0B
    L3 --> L0A
    L2 --> L0B
    L2 --> L0A
    L1A --> L0B
    L1A --> L0A
    L1B --> L0B
    L1B --> L0A
```

### Crate Responsibilities

| Layer | Crate | WASM-Safe | Responsibility |
| :--- | :--- | :---: | :--- |
| **L0** | `cli-anything-evidence` | Yes | `EvidenceId` (SHA-256 content-addressed), `EvidenceRecord`, `Confidence`, `ResidualUnknown`, `ResultBudget` summarizer/pager, `ToolError` + `ErrorKind` -> exit code mapping. Zero I/O. |
| **L0** | `cli-anything-ir` | Yes | Canonical `WireExchange`, `OrderedHeaders`, `BodyEncoding`, `TransportMeta` (HTTP/1.1, H2, H3, WS, SSE, gRPC, IPC), `AuthFlow`, `TargetSpec`, `CliSpecDocument` (v0.3), strict conformance validator (schema + referential + lint layers), `usage.kdl` & `opencli.json` renderers. Zero I/O. |
| **L1** | `cli-anything-wire` | Partial | HAR 1.2 / cassette JSONL / PCAP parsers, deterministic secret scrubber, double-run noise wildcard detector, normalizer pipeline (`timestamps`, `uuids`, `key-order`, `volatile-headers`, custom regex), byte-exact & semantic wire diff engine, Tier 2 symbolic regression (`symbolic` — numeric formulas & string/hash transforms), local HTTP replay/mock server, drift classifier, mutation `selftest`. |
| **L1** | `cli-anything-inspect` | Partial | Target classifier (`Web`, `Android`, `Ios`, `Desktop`, `Spec`), OpenAPI/GraphQL/Protobuf/HAR/JS-bundle/APK/IPA/ASAR/Desktop IPC extractors, Auth state-machine synthesizer, Clean-Room vs Authorized-Deep capability guards. |
| **L2** | `cli-anything-codegen` | Yes | Compiles `TargetSpec` into a complete Rust `clap` 4 project (wired to `clispec` v0.3, `clig`, `keyring`, wire-faithful HTTP client, cassette tests), ultra-terse `SKILL.md` + `references/`, `usage.kdl`, `opencli.json`, plus `skill-lint` token/word budget enforcer. |
| **L3** | `cli-anything-engine` | No | Unified `ToolSpec` dispatch registry, `ProjectWorkspace` (`.cli-anything/`), `PolicyMode` enforcement, `Obligations` & `Rules` ledgers, 5-gate verification pipeline (`wire-fidelity`, `clispec-conformance`, `skill-budget`, `output-ux`, `security-hygiene`), coding-agent orchestrator adapter (Claude Code / ACP). |
| **L4** | `cli-anything-mcp` | No | JSON-RPC 2.0 MCP stdio server exposing `ToolSpec`s with `CLI_ANYTHING_MCP_FAMILIES` tool-family scoping and retained-evidence budget paging. |
| **L5** | `apps/cli-anything` | No | Dogfooded `clig` + `clispec` v0.3 Rust binary exposing every workflow + `mcp` + `doctor` + `score` + `skill-lint` + `selftest`. |
| **Gov** | `xtask` | No | Workspace invariant checks: `layers`, `schemas`, `secrets`, `tools`, `ci`. |

---

## 3. End-to-End Pipeline Dataflow

```mermaid
flowchart LR
    T["Target Input<br/>(URL / HAR / APK / IPA / Desktop / OpenAPI)"] --> R["1. Route & Policy Check<br/>(CleanRoom | AuthorizedDeep)"]
    R --> C["2. Inspect & Capture<br/>(Static Extractors + Dev Proxy / CDP / IPC)"]
    C --> S["3. Scrub & Cassette<br/>(Secret Redaction + Digest Lock + Double-Run Wildcards)"]
    S --> I["4. Synthesize IR<br/>(Endpoints, Auth Graph, Pagination, Effects, Cardinality)"]
    I --> G["5. Codegen<br/>(Rust CLI + SKILL.md + usage.kdl + Cassette Tests)"]
    G --> V["6. Multi-Gate Verify<br/>(Wire Diff + clispec Score + Skill Lint + Selftest)"]
    V -->|Fail| F["Fix Loop<br/>(Agent / Rules Ledger)"]
    F --> G
    V -->|Pass| D["7. Ship & Monitor<br/>(Binary + Skill Package + CI Drift Watch)"]
```

---

## 4. Core Data Models

### 4.1 Wire Exchange IR (`cli-anything-ir`)
Unlike generic HTTP client generators that flatten headers into unordered maps and lose framing details, `WireExchange` preserves every wire-significant attribute:

- **Transport**: `Http11 | Http2 | Http3 | WebSocket | Sse | Grpc | LocalIpc(IpcKind)`
- **TLS / ALPN Metadata**: Negotiated ALPN (`h2`, `http/1.1`, `h3`), mTLS client cert requirement flag, SNI host (strictly standard TLS via `rustls` — no TLS fingerprint spoofing or security bypasses).
- **Request**:
  - `method`, `raw_target` (preserving exact percent-encoding and query parameter order), `http_version`
  - `headers: Vec<(String, String)>` (preserving exact wire order, duplicate headers like `Cookie`/`Set-Cookie`, and original casing for HTTP/1.1)
  - `body`: `WireBody` (`Empty | Json(CanonicalOrRaw) | FormUrlEncoded(Vec<(String,String)>) | Multipart { boundary, parts } | Protobuf { message_type, raw_b64, decoded_json } | Binary { media_type, raw_b64 } | Text`)
  - `content_encoding`: `Identity | Gzip | Deflate | Brotli | Zstd`
- **Response**:
  - `status`, `headers: Vec<(String, String)>`, `body: WireBody`, `stream_frames: Vec<StreamFrame>` (for SSE/WS/gRPC streaming)
- **Provenance & Normalization**:
  - `evidence_id`, `captured_at`, `redactions_applied: Vec<RedactionRecord>`, `volatile_fields: Vec<JsonPointer>`

### 4.2 Target Surface & Command IR
Maps discovered protocol primitives into `clig` + `clispec` v0.3 commands:
- **Resource-Action Taxonomy**: Automatically normalizes URL paths / RPC methods / IPC channels into consistent `<resource> <verb>` flat paths (e.g., `todos list`, `todos create`, `todos delete`) with stutter removal.
- **Safety & Retry Inference**:
  - `GET`/`HEAD` -> `effects: read_only`
  - `PUT`/`DELETE` with deterministic key -> `effects: idempotent`, destructive `DELETE` gets `confirmation_bypass_arg: "--yes"` + `--dry-run`
  - `POST` creating resources -> `effects: non_idempotent` + `--idempotency-key` header/field binding (or explicit documentation if upstream lacks idempotency keys)
- **Cardinality & Pagination Inference**:
  - Detects cursor tokens (`next_cursor`, `after`, `pageToken`, `Link: rel="next"`), offset/limit, or page/per_page patterns across captured traces and marks commands `single | bounded | unbounded`, automatically wiring `--limit`, `--cursor`/`--offset`, `--fields`, and in-band `total`/`next_cursor`/`truncated` metadata.

### 4.3 Auth State Machine Model
Models legitimate, user-authorized authentication flows declaratively rather than hardcoding secrets:
- `None`
- `ApiKey { placement: Header | Query, name, env_var, keyring_key }`
- `BearerToken { env_var, keyring_key, refresh_endpoint? }`
- `PasswordLogin { login_path, username_field, password_field, password_md5, static_fields, bearer }`
- `OAuth2Pkce { authorize_url, token_url, scopes, redirect_uri, token_refresh }`
- `OAuth2DeviceCode { device_code_url, token_url, scopes }`
- `BrowserSession { login_url, cookie_domains, csrf_header?, csrf_cookie?, check_endpoint }` (user authenticates themselves in their own browser; session stored `chmod 600` or OS keyring; bounded 3-step refresh: memory -> reload disk -> fail with structured `auth` error + hint)
- `MutualTls { cert_path_env, key_path_env }`
- `RequestSigning { algorithm: HmacSha256 | AwsSigV4 | CustomSpec, signed_headers, timestamp_header, nonce_header }`

### 4.4 Project Workspace Layout (`.cli-anything/`)
Each target workspace is self-contained, auditable, crash-resumable, and version-controllable:

```text
<target-workspace>/
├── cli-anything.toml           # Target metadata, policy mode, auth config, normalizers
├── .cli-anything.lock          # Advisory flock + in-process registry lock (0o600, O_CLOEXEC, <=120-rune note)
├── evidence/
│   └── ledger.jsonl            # Content-addressed EvidenceRecords + ResidualUnknowns
├── cassettes/
│   ├── cases.json              # SHA-256 digest lockfile, normalizers, wildcard fields
│   └── *.cassette.jsonl        # Redacted wire recordings (safe to commit to git)
├── specs/
│   ├── target-ir.json          # Canonical TargetSpec IR
│   ├── clispec.v0.3.json       # Generated clispec v0.3 document
│   ├── usage.kdl               # jdx/usage spec for completions & man pages
│   └── opencli.json            # OpenCLI companion spec
├── state/
│   ├── checkpoints/<run>.json  # Atomic durable crash-resumable checkpoints (0o600, O_NOFOLLOW reads)
│   └── runs/YYYY-MM-DD/*.jsonl # Date-sharded bounded JSONL run journals (--keep-runs) + rebuildable index.jsonl
├── obligations.toml            # Coverage obligations & user-approved waivers
├── rules.jsonl                 # Persistent user corrections preserved across regens
├── reports/
│   ├── gate-report.json        # Multi-gate verification summary
│   └── drift-report.md         # CI upstream-vs-CLI drift diff
└── generated/
    ├── Cargo.toml              # Standalone generated Rust CLI crate (unsafe_code = "forbid")
    ├── src/                    # clap 4 CLI + wire-faithful client + MCP server
    ├── tests/                  # Wire replay + clispec conformance + golden CLI contract snapshots
    └── skills/<name>/
        ├── SKILL.md            # <= 200-word ultra-terse agent skill
        └── references/         # Progressive disclosure docs
```

---

## 5. Policy & Security Architecture

### 5.1 Clean-Room vs Authorized-Deep Mode
Inspired directly by `craft-anything`'s `clean_room.rs` engine guard:
- **`CleanRoom` (default)**: Permits public specs (OpenAPI, GraphQL SDL, `.proto`), user-supplied HAR exports, standard HTTP observation of endpoints the user owns/is authorized to query, and public documentation. Refuses binary disassembly, APK/IPA decompilation, or local process attachment.
- **`AuthorizedDeep` (explicit opt-in `--policy authorized-deep` + written target authorization attestation)**: Unlocks static inspection of user-owned/debug client bundles (JS/TS AST, Electron `.asar`, Android APK/DEX/protobuf descriptors, iOS IPA plists/resources, desktop IPC/D-Bus/AppleScript) and local authorized dev-proxy capture.

### 5.2 Hard Refusal Boundaries (Active in ALL Modes)
`cli-anything` never implements, scaffolds, or orchestrates:
- CAPTCHA, Turnstile, proof-of-work, or anti-bot challenge solving/evasion
- DRM, copy-protection, or license-check circumvention
- Device-attestation spoofing (Apple App Attest / DeviceCheck, Google Play Integrity / SafetyNet)
- SSL-pinning bypass injection or jailbreak/root-detection evasion against third-party binaries
- Credential harvesting, session hijacking, or vulnerability exploitation

When a target presents a bot challenge, DRM wall, hardware attestation check, or interactive SSO login, both `cli-anything` and every generated CLI **fail cleanly and explicitly** with dedicated `clispec` error kinds (`bot_challenge_required`, `attestation_unsupported`, `auth`, `tty_required`) and an actionable human hint.

---

## 6. Concurrency, Sandboxing, and Governance Invariants

Full specification and enforcement mapping: [Gauntlet Standards Synthesis](research/GAUNTLET-STANDARDS.md).

- **Determinism-First Separation & Simulation Seams**: Core crates (`L0–L2`) perform zero LLM calls, zero network I/O, and zero wall-clock/OS-RNG reads in synthesis, codegen, diffing, or linting; `BTreeMap` and ordered `Vec` preserve deterministic output ordering; `version` carries `build_mode` beside the semver string; injectable clock/RNG/I/O seams enable byte-for-byte seeded replay while keeping OS CSPRNG strictly intact for production credentials.
- **Workspace Safety & Headless Isolation**: `unsafe_code = "forbid"` across all crates; `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::unimplemented`, and `clippy::todo` denied in non-test code. `cargo xtask layers` enforces strict downward `L0 -> L5` layering and keeps headless crates free of TUI/UI dependencies.
- **Guarded Opens, Atomic Durable Writes & Cross-Platform Locks**:
  - Untrusted or workspace-reachable reads (checkpoints, lockfiles, configs) open with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verify `S_IFREG` via `fstat` on the open descriptor, and then clear `O_NONBLOCK`—defeating TOCTOU symlink races and planted-FIFO hangs.
  - Durable writes (`ledger.jsonl`, checkpoints, token caches, cassette lockfiles, journals) create private dirs (`0o700`) with ancestor `fsync`, write sibling temp files (`0o600`), `fsync`, atomically `rename`, and `fsync` the parent dir.
  - Exclusive directory/refresh locks pair OS `flock` (`O_CLOEXEC`) with an **in-process realpath lock registry** so Linux (per-open-file-description) and macOS (per-process) locking behave identically.
- **Bounded Streams & Subprocess Containment**: Partial NDJSON lines without `\n` cap at `1 MiB` (`ndjsonPendingMax`, $O(n)$ scan, split-write byte invariance); spawned external tools and optional coding agents run in dedicated OS process groups with a `10s` pipe-drain `WaitGrace`, bounded capture writers (`Capped()`), and absolute-only `PATH` resolution.
- **Secret, Identity & Control-Char Hygiene**: Pre-disk scrubbing removes tokens, cookies, URL userinfo, `$HOME` prefixes (`~/`), and `user@host` emails; control characters are stripped *before* (and verified idempotently *after*) secret redaction to prevent `tok\x1fen=secret` join bypasses; `argv` redaction preserves non-secret flags like `--token-budget`; HTTP replay/dev logs record route patterns only (never raw query strings). `cargo xtask secrets` blocks accidental leaks in CI.
- **Privacy, Zero Ambient Telemetry & Contract Pinning**: Zero default network telemetry (never defaulting OTLP to `localhost`); strict fail-loud validation when opt-in telemetry is enabled; bidirectional CLI contract snapshots (flags, commands, defaults, exit codes, env vars) + static AST `env-surface` audit; pre-parse `jsonRequested` stderr envelopes, `replaceExit` broken-pipe truthfulness, and `NO_TUI` / `NO_COLOR` / `NO_MOTION` accessibility guards.
- **Deterministic Offline Tests & Supply-Chain Discipline**: Replay tests run 100% offline with zero network dependencies; planted-fault tests (FIFOs, symlinks, broken pipes, corrupt handoffs, bloated skills) never silently skip; releases verify constant-time SHA-256 `checksums.txt`, two-tree reproducibility, zero-dependency CycloneDX 1.5 SBOMs, 40-char SHA-pinned CI actions, and direct-dependency containment.
