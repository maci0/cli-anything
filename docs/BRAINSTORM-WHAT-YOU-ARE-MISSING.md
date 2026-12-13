# Brainstorm: Everything You're Missing (Blind Spots, Hard Problems & Differentiators)

> An opinionated list of non-obvious technical traps, architectural blind spots, and killer features that separate a toy API-wrapper generator from a production-grade `cli-anything` platform.

---

## 1. Protocol & Wire-Level Blind Spots

### 1.1 "100% Wire Compatibility" Has 7 Subtle Layers Beyond URL + JSON
Most naive CLI generators copy URL + method + JSON body and break immediately in production. Real wire fidelity requires modeling all seven layers:
1. **HTTP Version & Framing**: HTTP/1.1 vs HTTP/2 (`h2` pseudo-header ordering `:method`, `:authority`, `:scheme`, `:path`, `SETTINGS` frame parameters, `WINDOW_UPDATE`, multiplexed streams) vs HTTP/3 (QUIC). Some backends behave differently or reject requests on HTTP/1.1 vs HTTP/2.
2. **Exact Header Casing, Ordering & Duplicates**: HTTP/1.1 headers are technically case-insensitive, yet legacy gateways and custom signers hash exact header names/order. `Cookie`, `Accept`, and custom headers can appear multiple times. Using a `HashMap<String, String>` destroys wire fidelity — you need an ordered `Vec<(HeaderNameRaw, HeaderValueRaw)>` throughout the Wire IR.
3. **Query Parameter & Path Encoding**: `%20` vs `+`, unencoded brackets `filter[status]=open` vs `filter%5Bstatus%5D=open`, repeated keys `?tag=a&tag=b` vs comma-joined `?tag=a,b`, and query parameter ordering (critical for HMAC/SigV4 request signing and CDN cache keys).
4. **JSON Number & Key-Order Semantics**: `1` vs `1.0`, 64-bit integer precision loss (`1234567890123456789` in JS/JSON parsers), Unicode escaping (`\u0026` vs `&`), and key ordering in canonical signed payloads. (`rust-anything` explicitly enables `serde_json`'s `float_roundtrip` and `preserve_order` features for this exact reason!)
5. **Multipart Boundary & Part Ordering**: Multipart form uploads often depend on field ordering (e.g., S3 presigned POSTs require `file` to be the *last* part) and exact `Content-Disposition` / `Content-Type` per part.
6. **Compression & Transfer Encoding**: `Accept-Encoding: gzip, deflate, br, zstd` negotiation and compressed *request* bodies (`Content-Encoding: gzip` on mobile telemetry/batch endpoints!).
7. **Non-REST Wire Protocols**:
   - **gRPC / gRPC-Web / Connect** (5-byte length-prefixed Protobuf frames + `grpc-status` trailers)
   - **GraphQL Persisted Queries (APQ)** — mobile/web apps send SHA-256 hashes instead of query strings, and hashes rotate every release!
   - **Next.js RSC Flight / Google `batchexecute` / tRPC batching / JSON-RPC 2.0** — multiplexed RPC frames packed inside text or array envelopes (`wrb.fr`, `)]}'` XSSI prefixes!).
   - **SSE, WebSockets, Long-Polling, NDJSON Streams** — stateful bidirectional or unidirectional streaming frames, heartbeat/ping intervals, reconnect `Last-Event-ID`.

### 1.2 The "Mobile API Shortcut" (Cross-Target Advantage)
Something almost nobody realizes: **when an app exists on Web, iOS, and Android, the iOS/Android API is frequently 10x cleaner than the web app!**
- Web apps often use messy SSR HTML, Next.js RSC flight chunks, obfuscated BFFs, or heavy cookie/CSRF dances.
- Native iOS/Android apps (when analyzing your own or authorized debug builds) typically speak crisp, strongly-typed **Protobuf/gRPC** or clean **versioned REST/GraphQL JSON** with bearer tokens!
- **Feature Idea**: **Multi-Target Cross-Synthesis** — let `cli-anything` ingest BOTH a web HAR and an authorized mobile/OpenAPI spec for the same service, automatically preferring the cleanest/most-typed transport per capability while preserving cross-target parity tests!

### 1.3 Dynamic Request Context & Derived Fields
Many APIs fail if you replay static captured values because certain fields are derived dynamically per request or session:
- **CSRF double-submit tokens** (read cookie `XSRF-TOKEN`, echo into header `X-XSRF-TOKEN`)
- **XSSI response prefixes** (`)]}'\n` stripped before JSON parsing)
- **Ephemeral build/client version headers** (`X-Client-Version`, GraphQL persisted query hashes, Next.js `buildId` fetched from HTML bootstrap)
- **Idempotency keys & client-generated UUIDs/timestamps** (`X-Request-Id`, `X-Idempotency-Key`, monotonic sequence numbers)
- **ETag / `If-None-Match` / `If-Modified-Since` conditional caching** and optimistic concurrency (`If-Match` -> `412 Precondition Failed` mapped to `clispec` `conflict` exit code `5`!)
- **Feature Idea**: **Dataflow Taint Graph** during capture synthesis — automatically track which response field / cookie / HTML bootstrap value flows into which subsequent request header/param, turning brittle static values into declarative **Dependency Extractors**!

---

## 2. Authentication, Sessions & Compliance Blind Spots

### 2.1 Auth Is a State Machine, Not a Static Header
Most CLI generators treat auth as a single `API_KEY`. Real apps have multi-step lifecycles:
- Bootstrap anonymous session -> exchange OAuth2 PKCE / Device Code -> short-lived access JWT (15m) + rotating refresh token (single-use! Concurrent agent calls refreshing simultaneously will *revoke* the token family if you don't serialize refreshes behind an OS file lock!).
- **Multi-account / Multi-profile isolation**: Agents routinely operate across `personal`, `work`, `staging`, `prod` profiles (`--profile staging`, `CLI_PROFILE`). Never share one global token file!
- **Single-Flight Refresh Lock**: If 5 parallel subagents run `<cli>` when the access token expires, all 5 try to refresh simultaneously. Without a cross-process lock + double-check-after-lock, the 2nd refresh invalidates the 1st! Every generated CLI MUST wrap token refresh in an advisory file lock.
- **Credential Hygiene**:
  - OS Keyring first (`keyring` crate: macOS Keychain, Linux Secret Service, Windows Credential Manager), encrypted `chmod 600` fallback for headless Linux CI.
  - NEVER accept tokens/passwords via CLI flags (`argv` leaks to `ps`, shell history, and LLM transcripts). Enforce `--token-stdin` / env vars / keyring.
  - **Automatic Secret Scrubbing in Cassettes**: Before a single byte of captured traffic hits disk, scrub `Authorization`, `Cookie`, `Set-Cookie`, JWTs, API keys, emails, and PII with deterministic HMAC-salted placeholders (`<REDACTED:BEARER:1>`) so cassettes remain structurally wire-equivalent and safe to commit to Git!

### 2.2 Authorization & Anti-Abuse Boundary (Why Explicit Refusal Beats Fragile Bypasses)
A huge trap in tools like `CLI-Anything-WEB` is relying on stealth browsers or anti-bot/WAF/CAPTCHA bypasses:
- It violates Terms of Service / security policies, creates legal liability, and breaks constantly.
- Worse for agents: silent failures or infinite retry loops burn thousands of tokens.
- **Better Architecture**:
  - Explicit `CleanRoom` (default) vs `AuthorizedDeep` (explicit user opt-in for owned/authorized targets) modes enforced by the engine.
  - First-class detection and **honest structured refusal** for CAPTCHAs, WAF challenges, DRM, and hardware attestation (`bot_challenge_required`, `attestation_unsupported`, `drm_protected`), immediately telling the agent to stop retrying and guiding the user to an official API, authorized test environment, or interactive browser login.

---

## 3. Verification, Replay & Drift Blind Spots

### 3.1 The "False Green" Test Suite Trap
How do you know your wire-diff and gate suite actually catches bugs instead of silently ignoring mismatches?
- Borrow **`rust-anything`'s `selftest` (Mutation Testing for Gates)**: `cli-anything selftest` intentionally injects faults into a scratch copy of a generated CLI (drops a required header, flips query param encoding, changes JSON float formatting, leaks stderr onto stdout, breaks an exit code, exceeds `SKILL.md` word limit) and **proves that `diff`, `score`, and `gate` reject every single fault**!

### 3.2 Double-Run Noise Detection & Semantic Normalizers
Replaying against a live service or comparing two captures fails on benign nondeterminism (`Date`, `ETag`, `X-Request-Id`, UUIDs, timestamps, unordered JSON arrays/keys).
- Run each capture scenario **twice** (like `rust-anything app record`) to automatically identify volatile fields and emit minimal targeted wildcards — NEVER blindly ignore whole headers or response bodies.
- Distinguish **strict wire contract fields** (status code, required headers, media type, JSON schema, exact enum values, error codes) from **volatile metadata** (request IDs, server timings).
- Support **deterministic clock & RNG pinning** inside the generated CLI (`CLI_TEST_CLOCK`, `CLI_TEST_RNG_SEED`) so signed timestamps, nonces, and idempotency keys match byte-for-byte during replay!

### 3.3 Continuous Upstream Drift Detection & Auto-Healing PRs
Reverse-engineered CLIs rot because upstream APIs change silently.
- **`cli-anything drift`** (scheduled in GitHub Actions cron):
  1. Replays recorded cassettes offline against the generated CLI (catches CLI regressions).
  2. Optionally probes read-only canary endpoints against live/staging upstream (with user-approved credentials) and diffs live responses against recorded schemas (catches upstream breaking changes: renamed fields, rotated GraphQL persisted query hashes, deprecated endpoints, new required headers).
  3. Produces a clean `drift-report.md` classifying each change as `upstream_changed`, `cli_regressed`, or `new_field_additive`, and can automatically open a draft PR / trigger `cli-anything refine`!

### 3.4 Stateful Workflow & Side-Effect Testing (Not Just Isolated Requests)
Single-request replay misses multi-step invariants:
- `create -> get -> update -> list (verify present) -> delete -> get (verify 404)`!
- **Stateful Mock Replay Server**: The built-in replay server shouldn't just be a static lookup table — it should support **ordered sequence matching** (state transitions per cassette step), **idempotency-key deduplication testing**, and **fault/chaos injection** (`429 Retry-After`, `401` mid-session token expiry, `503` transient failure, truncated chunked body, slow trickle SSE) to prove the generated CLI's retry, backoff, and error-envelope contracts actually work!

---

## 4. AI Agent Ergonomics & Safety Blind Spots

### 4.1 Token Economy Beyond `SKILL.md`
Writing `SKILL.md` in "as few words as possible" is step 1. The **bigger** token leak happens at *runtime* when an agent calls the CLI!
- **Context-Window Bomb Prevention**: A single `list` call returning 500 verbose JSON objects burns 80,000 tokens. Every generated CLI needs:
  - Strict `clispec` v0.3 `unbounded` pagination (`--limit` defaulting conservatively, e.g., `20`, with explicit `truncated: true` + `next_cursor`),
  - Server-side OR client-side field projection (`--fields id,title,status`),
  - Compact output formats (`-o toon` for tabular arrays saves 40–60% tokens vs JSON; `-o ndjson` for streaming),
  - **Response Budget / Spill-to-File** (`--max-bytes 32768`): if a response exceeds the agent's budget, write the full payload to a temp file and emit a compact summary + pointer + `jq`/projection hint (inspired by `rea`'s `agent_result_budget_bytes` and `rust-anything result <id>`!).
- **Zero-Duplication `SKILL.md` Rule**: Never list all flags in `SKILL.md`. Put the **5-second mental model** (when to use, auth 1-liner, compact command table, 3 recipes, top gotchas) in `<= 200 words`, and teach the agent: `Run '<cli> schema <cmd>' for exact flags/types`.

### 4.2 Agent Blast-Radius Guardrails (Permissions, Budgets & Policy Profiles)
AI agents hallucinate arguments, loop on retries, and parallelize recklessly! Generated CLIs should ship with built-in agent safety rails:
- **`--read-only` / `CLI_READ_ONLY=1` Policy Mode**: Hard-blocks any command whose `clispec` `effects != "read_only"` at the argument-parser boundary (before network code runs!), returning `policy_denied`. Ideal for giving research/triage agents safe access to a full CLI!
- **`--dry-run`**: Works on EVERY mutating command and prints the exact structured HTTP request/IPC payload (with secrets redacted) that *would* be sent.
- **Cross-Process Rate-Limit Budget Sharing**: If 10 parallel subagents invoke `my-app-cli`, they share the same upstream rate limit! Persist a tiny shared token-bucket / `Retry-After` cooldown file in XDG cache (locked atomically) so when agent #1 hits `429 Retry-After: 30`, agents #2–#10 immediately respect the cooldown instead of hammering the server and getting the user banned!
- **Audit Trail (`audit.jsonl`)**: Optional local append-only log of every mutating command invoked (timestamp, profile, command, idempotency key, exit code — secrets stripped) so humans can audit what an autonomous agent did.
- **Confirmation Gate without TTY**: Per `clispec` v0.3, destructive commands (`delete`, `cancel`, `send`, `transfer`, `publish`) MUST refuse when stdin is not a TTY unless `--yes` is explicitly passed — preventing accidental destruction by an unguarded agent loop.

### 4.3 Input Hardening Against Agent Hallucinations
Agents frequently pass plausible-but-broken inputs:
- Path traversal (`../../etc/passwd`) in file download names derived from remote API filenames -> sanitize/jail all remote-suggested filenames!
- Control characters / CRLF injection (`\r\n`) in header or query values -> reject strictly before hitting `hyper`.
- Hallucinated IDs (`"item_123"`, `"TODO"`, `""`) or swapped positional args -> validate patterns/types before network calls and return exit code `2` (`usage`) with actionable hints.
- Confusable flags -> consistent noun-verb grammar across every CLI generated by `cli-anything` so an agent trained on one CLI knows 90% of every other CLI!

### 4.4 Desktop & Mobile App Edge Cases You Shouldn't Ignore
- **Desktop apps without HTTP APIs**: Many native macOS/Linux/Windows apps (Blender, GIMP, Obsidian, Apple Notes, DAWs, CAD) don't speak HTTP at all! Support **all 4 desktop adapter strategies**:
  1. **Local HTTP/WebSocket loopback API** (Electron DevTools, local daemon APIs like Ollama/Docker/Obsidian REST)
  2. **OS IPC & Scripting Bridges** (macOS AppleScript/JXA/URL schemes/Shortcuts, Linux D-Bus/MPRIS/Wayland/XDG portals, Windows COM/Named Pipes/UIA)
  3. **Persisted-Format Lift** (direct transactional read/write of SQLite/JSON/YAML/ZIP/3MF/Plist project files with file locking & app-as-oracle validation — from `HKUDS/CLI-Anything`!)
  4. **CLI/Library Wrapper Lift** (wrapping messy existing binaries/SDKs into clean `clispec` v0.3 interfaces)
- **Resumable Binary Uploads/Downloads**: Chunked multipart uploads (tus, S3 multipart, Google resumable upload) with progress on `stderr`, SHA-256 verification, `--resume`, and atomic `.part` -> final rename.
- **Async Long-Running Jobs**: Many real app actions (video export, report generation, AI generation) return `202 Accepted` + `job_id`. Generate clean `--wait` (with exponential backoff + `--timeout` + `stderr` progress) AND async `jobs status <id>` / `jobs wait <id>` primitives!

---

## 5. Developer & Ecosystem Features That Multiply Adoption

1. **Interactive `cli-anything doctor` & `cli-anything score`**:
   - `score <binary>` grades ANY CLI binary (generated or hand-written!) against `clig.dev` + `clispec` v0.3 + `SKILL.md` token budget, emitting a 0–100 scorecard with exact failing checks.
2. **`cli-anything refine <workspace> [--focus <area>]`**:
   - Compares newly captured traffic or updated app versions against the existing CLI, identifies uncovered endpoints/fields (`obligations` diff), and incrementally adds commands without clobbering manual rules (`rules.jsonl`) or existing contracts!
3. **Dual Distribution (Single Rust Binary + MCP + Package Managers)**:
   - Every generated CLI compiles to a zero-dependency native binary (~3–8 MB stripped) AND exposes `<cli> mcp-serve` over stdio (so both bash-based agents and pure-MCP agents use the exact same verified engine!).
   - Auto-generates `cargo-dist` / GitHub Release workflow, Homebrew formula, `mise`/aqua registry entry, and `npx skills add` manifest.
4. **Skill Eval Harness (Task Success per Token)**:
   - Measure generated `SKILL.md` + CLI pairs on standardized offline agent tasks against the replay server: track **task pass rate**, **tool calls to completion**, **total prompt+stdout tokens consumed**, and **error recovery rate**. Optimize the skill & schema compiler empirically!
5. **Cross-CLI Composability**:
   - Because every CLI generated by `cli-anything` speaks identical `clispec` v0.3 NDJSON/JSON envelopes and `-` stdin conventions, agents and humans can pipe them seamlessly:
     ```bash
     linear-cli issues list --state triage -o ndjson \
       | slack-cli messages send --channel '#triage' --from-stdin --dry-run
     ```
6. **Zero-Config Offline Sandbox for Agent RL / Evals** (inspired by `rea`'s AgentEnv):
   - Since `cli-anything` already builds a stateful deterministic replay server from cassettes, any generated CLI automatically doubles as an **offline deterministic sandbox environment** for testing and evaluating AI agents safely with zero live API side effects!

---

## 6. Production CLI Hardening & Determinism Blind Spots (Lessons from `maci0/gauntlet`)

Even well-specified CLIs fail in subtle ways under parallel agents, hostile repositories, broken pipes, screen readers, and supply-chain attacks. See [Gauntlet Standards Synthesis](research/GAUNTLET-STANDARDS.md) for the full catalog; the non-obvious traps every `cli-anything` CLI must guard against are:

1. **Determinism-First Core vs LLM-in-the-Loop Fragility**:
   - Putting an LLM on the critical path for route extraction, schema merging, codegen, `SKILL.md` rendering, wire diffing, or verification makes builds slow, non-reproducible, expensive, and non-auditable.
   - Keep **100% of the core pipeline in deterministic pure Rust** (with injected clock/RNG/I/O seams per `dst-review`, `BTreeMap`/ordered containers, and `build_mode` beside `version`), confining optional coding-agent refinement strictly behind deterministic verification gates that agents cannot weaken or waive.
2. **Control-Character Token-Join Redaction Bypass (`redactcontrol_join_test.go`)**:
   - A naive pipeline that runs secret/email redaction *before* stripping control bytes lets `tok\x1fen=secret` or `alice@\x120example.com` slip past regexes, only for display sanitization to remove `\x1f`/`\x12` and reconstruct the live secret in logs!
   - Always sanitize control characters before (and re-verify idempotently after) redaction; redact `argv` tokens and URL userinfo in place while preserving non-secret flags containing `"token"` (`--token-budget`, `--max-tokens`); shorten `$HOME` -> `~/` and strip `user@host` in exports.
3. **TOCTOU Symlinks & Planted FIFOs on Checkpoints/Lockfiles (`safefile`, `checkpoint_planted_test.go`)**:
   - Checking `lstat` then calling `open` is racy and hangs forever if an untrusted workspace plants a FIFO at a checkpoint, config, or lock path.
   - Open workspace-reachable files with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `fstat` the open descriptor to verify `S_IFREG`, and only then clear `O_NONBLOCK`. Never skip a planted-fault test ("a skipped gate reads as a passed planted-node refusal").
4. **macOS vs Linux `flock` Semantics (`internal/runner/lock.go`)**:
   - `flock` binds to the open file description on Linux (conflicting inside one process) but to the process on macOS (silently succeeding on a second open in the same process).
   - Pair `flock` with an **in-process realpath lock registry** and `O_CLOEXEC` so child processes cannot inherit the lock and behavior is identical across Linux and macOS.
5. **Pre-Parse JSON Envelopes, Broken-Pipe Truthfulness & Bounded NDJSON**:
   - If a caller passes invalid flags alongside `-o json`/`--json`, a CLI that waits until `clap` succeeds to enable JSON mode fails to emit the JSON error envelope. Scan raw `argv` pre-parse (`jsonRequested`) so even parse errors emit a valid last-line `stderr` JSON envelope.
   - On a broken pipe (`EPIPE`) after an earlier warning, overwrite the exit record (`replaceExit`) so the envelope reports the real fatal write error—and report it once, never duplicating it on deferred flush.
   - Cap partial NDJSON lines without `\n` at `1 MiB` (`ndjsonPendingMax`) so an endless stream cannot OOM the CLI; run spawned helpers in dedicated process groups with a `10s` pipe-drain grace and bounded capture writers.
6. **Silent Contract Drift, Float `> 2^53` Schema Corruption & Hidden Env Vars**:
   - Golden contract snapshots must pin flags, commands, **default values**, exit codes, and env vars bidirectionally against docs and `.env.example`.
   - Static AST audits (`xtask env-surface`) must catch every `std::env::var`/`var_os` read that isn't documented or allowlisted.
   - `schema` must omit `NaN`/`±Inf` and integer defaults past `±2^53` (which silently corrupt in float64 JSON consumers) and render duration defaults in the exact syntax the CLI parser accepts.
7. **Zero Ambient Telemetry & Screen-Reader / No-TUI Safety**:
   - Never emit telemetry by default or silently default OTLP to `localhost`; fail loudly on unsupported `OTEL_*` variables or clear-text auth headers to non-loopback hosts.
   - Honor `NO_TUI` / `<CLI>_TUI` BEFORE probing the terminal (WCAG 2.2 AA SC 1.3.1 screen-reader path), honor `NO_COLOR` / `NO_MOTION` / `REDUCED_MOTION` with explicit precedence, and keep headless crates free of TUI dependencies.
8. **Supply-Chain & Release Integrity**:
   - Verify release downloads with constant-time SHA-256 against `checksums.txt`, verify two-tree reproducible builds, emit a zero-dependency CycloneDX 1.5 SBOM from actual linked metadata, pin GitHub Actions to 40-char SHAs, pin fetched tools with `--ignore-scripts`, enforce direct-dependency containment, and execute documented backup/restore recipes twice in CI to prove idempotency.
