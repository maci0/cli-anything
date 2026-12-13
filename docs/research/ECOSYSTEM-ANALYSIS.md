# Ecosystem Research & Comparative Analysis

> Deep-dive synthesis of the projects, specifications, and architectural patterns that inspire `cli-anything` (December 2026).

## 1. Reference Projects Analyzed

| Project | Language | Core Paradigm | Standout Innovations Adopted by `cli-anything` | Gaps `cli-anything` Closes |
| :--- | :--- | :--- | :--- | :--- |
| **[`morluto/rea`](https://github.com/morluto/rea)** (Reverse Engineer Anything) | TS/Node + native provider bridges | Evidence-backed multi-target inspection via MCP & CLI | Evidence ledger (confidence, coverage, limitations, explicit **residual unknowns**); agent result budgets (`delivery.agent_result_budget_bytes`, `detail: summary \| complete` with retained Evidence IDs); scoped MCP tool families (`REA_MCP_TOOL_FAMILIES`); target routing across ASAR/APK/IPA/Apple bundles/protobuf descriptors/PCAP/HAR; clear responsible-use boundary (`DISCLAIMER.md`). | Stops at investigation/knowledge extraction; does not compile wire-faithful standalone CLIs or enforce `clispec`/`clig` contracts. |
| **[`storytold/craft-anything`](https://github.com/storytold/craft-anything)** | Pure Rust workspace (`L0–L6` + `xtask`) | Unified Rust inspection engine driving GUI, CLI, MCP, and agent rebuilds | Strict layered Cargo workspace (`L0..L6`) enforced by `cargo xtask layers`; `unsafe_code = "forbid"` & `deny(unwrap_used, expect_used, panic)`; single `ToolSpec` registry backing CLI + MCP + agent dispatch; **Clean-Room vs Deep** policy gate enforced at engine level; external engine SHA-256 install pins; WASM component plugins (`plugin.wit`) with fuel/memory caps + external MCP plugins; ACP agent orchestration (Claude Code, Codex, Copilot, Gemini CLI, OpenCode); `xtask` governance (`layers`, `locks`, `secrets`, `tools`, `schemas`, `wasm`, `licenses`). | Rebuilds full GUI/web/game clones rather than wire-compatible CLIs that interoperate cleanly with live APIs/apps and agent specs. |
| **[`erkamyaman/rust-anything`](https://github.com/erkamyaman/rust-anything)** | Rust | Ground-truth behavioral recording & incremental Rust porting | Record/diff/gate/fuzz/shadow/drift/selftest lifecycle; double-run noise detection (`[..]` wildcards); `--pin-clock` & RNG pinning; saved normalizers (`timestamps`, `uuids`, `key-order`, custom regex); cassette digest files (`*.cases.json`) to prevent fixture tampering/staleness; `app capture` / `app replay` / `app shadow` / `app drift` (distinguishes "upstream changed" vs "port regressed"); `selftest` mutation verifier proving gates catch defects; `obligations --check` & `rules --add` persistent correction memory; `brief` / `explain` / `result <id>` low-token agent UX. | Ports local codebases/servers you own the source of; does not reverse-engineer remote/mobile/desktop client protocols into agent CLIs. |
| **[`HKUDS/CLI-Anything`](https://github.com/HKUDS/CLI-Anything)** | Python (Click) + Claude Code plugin | Agent-native CLI harnesses for open-source GUI software | Three desktop lift modes (scriptable backend like `bpy`, live app IPC bridge, persisted-format edit with app as render oracle); `HARNESS.md` SOP; `refine` coverage-gap expansion loop; `preview-bundle/v1` immutable snapshot + `session.json` + `trajectory.json` persistence model; `CLI-Hub` registry (`clianything.cc`). | Python/Click runtime dependency; focuses on open-source local desktop GUIs rather than wire-level web/mobile/desktop protocol fidelity or strict `clispec` v0.3 schemas. |
| **[`ItamarZand88/CLI-Anything-WEB`](https://github.com/ItamarZand88/CLI-Anything-WEB)** | Python (Click/httpx) + Claude Code plugin | Automated Playwright/mitmproxy web traffic capture -> Python CLI fleet | Specialized multi-agent review gates with strict scope boundaries (`traffic-fidelity-reviewer`, `harness-compliance-reviewer`, `output-ux-reviewer`, `cross-cli-consistency-checker`); protocol-family awareness (REST, GraphQL, Next.js RSC flight, SSR `__NEXT_DATA__`, JSON-LD, RPC); structured auth refresh state machine (bounded 3-attempt refresh, `chmod 600` credential storage); dual CLI + `mcp-serve` + REPL; CI matrix verification. | Python runtime overhead; lacks byte/frame-level wire replay verification, `clispec` v0.3 schema introspection, mobile/desktop targets, and includes stealth/anti-bot bypasses that `cli-anything` intentionally excludes for compliance and stability. |

---

## 2. CLI & Agent Standards Synthesized

### 2.1 Command Line Interface Guidelines ([`clig.dev`](https://clig.dev/))
`cli-anything` codifies `clig.dev` into generated Rust code and static lint checks:
- **Human-first & pipe-friendly**: Readable colored tables on a TTY; clean uncolored structured output when piped; honors `NO_COLOR`, `CLICOLOR`, `CLICOLOR_FORCE`, and `TERM=dumb`.
- **Stream hygiene**: Primary data strictly on `stdout`; progress spinners, diagnostics, hints, and errors strictly on `stderr`.
- **Arguments & flags**: Prefer named flags over cryptic positionals; full `--long` flags for everything; single-letter shortcuts only for universal options (`-o`, `-q`, `-v`, `-y`, `-h`, `-V`); `-` denotes `stdin`/`stdout` for file arguments; never accept secrets in `argv` (use `--token-stdin`, env vars, or OS keyring).
- **Exit codes (`0..125`)**: Distinct, documented failure classes (`0` ok, `1` internal, `2` usage, `3` auth, `4` not found, `5` conflict, `6` confirmation required, `7` TTY required, `8` rate limit / retryable, `9` network/protocol, `10` policy/boundary refusal, `11..63` tool-declared outcomes). Never collide with signal codes (`128 + sig`).
- **Configuration precedence**: `defaults < XDG config file < environment variables < CLI flags`.
- **Signals & robustness**: Clean shutdown on `SIGINT`/`SIGTERM` (second Ctrl-C forces immediate exit); graceful `SIGPIPE` handling; atomic writes + file locks for concurrent agent invocations.

### 2.2 The CLI Spec ([`clispec.dev`](https://clispec.dev/) — v0.2 frozen & v0.3 candidate)
Every CLI generated by `cli-anything` (and `cli-anything` itself) targets full `clispec` v0.3 conformance (with optional `--clispec-version 0.2` export):

1. **Structured Output**:
   - Canonical three-valued format selector: `--output` / `-o` with `auto | text | json | ndjson | yaml | toon` (`--json` kept as hidden convenience alias; `--format` used automatically if `-o` is bound to an output file path).
   - Default `auto` resolves via `isatty(stdout)`: TTY -> `text`, piped -> `json` (explicitly declared in schema `"output": {"tty": "text", "piped": "json"}`). Explicit `-o text` always wins even when piped (with ANSI stripped).
   - Collections wrap in `{"items": [...], "total": ..., "next_cursor": ..., "truncated": ...}` so metadata never breaks array shape.
   - Single-line JSON error envelope on the **last line of `stderr`** whenever the resolved output format is structured:
     ```json
     {"error":{"kind":"auth","message":"Session expired","hint":"Run '<cli> auth login'","retryable":false,"exit_code":3}}
     ```
   - Distinct `outcomes` array for non-zero non-error states (e.g., `diff` or `drift` exiting `1` when differences are found, writing the report to `stdout` with no error envelope).
2. **Schema Introspection**:
   - Zero-config, zero-auth, zero-network `<cli> schema [command path...]` subcommand validating against `clispec.dev/schema/v0.3.json`.
   - Flat `commands` list (`"name": "issues list"`, no routing-only group entries).
   - Every `data` command declares `cardinality` (`single | bounded | unbounded`) and `output_fields` (closed type set `string | integer | number | boolean | object | array` + separate `nullable: bool` + recursive `items`/`fields`) and/or `stdout_schema` (JSON Schema draft 2020-12).
   - Subtree filtering (`<cli> schema issues`) preserves top-level metadata while bounding tokens.
   - Root `--help` explicitly advertises `schema`.
3. **Stderr/Stdout Separation**: Enforced across all three `output_kind` axes (`data`, `stream`, `opaque`).
4. **Non-Interactive by Default**:
   - Destructive commands declare `confirmation_bypass_arg` (`--yes`), prompt only on TTY, and **refuse safely** without TTY emitting `confirmation_required` (exit `6`).
   - Inherently interactive commands (`repl`, `auth login` browser flow) declare `requires_tty: true` and fail fast with `tty_required` (exit `7`) without hanging.
   - Support `--dry-run` returning a structured preview of the exact wire request(s) that would execute.
5. **Safe Retries**:
   - Every command explicitly declares `effects`: `read_only | idempotent | non_idempotent`.
   - Idempotent mutations return `changed: bool` and emit `conflict` (exit `5`) on state mismatch.
   - Non-idempotent mutations declare `idempotency_key_arg` (`--idempotency-key`) or document why retry cannot be made safe.
6. **Bounded Output**:
   - Every `unbounded` command MUST declare `pagination` (`cursor` with `cursor_field`/`cursor_arg`/`limit_arg`, or `offset` with `offset_arg`/`limit_arg`) and `fields_arg` (`--fields`), and emit in-band `total`, `next_cursor`, or `truncated: true`. Silent truncation is forbidden.
   - Stream commands (`output_kind: "stream"`, `stream_format: "ndjson"`) flush each line immediately.
   - Opaque commands (`output_kind: "opaque"`, `media_type: "..."`) write raw artifact bytes untouched, with TTY binary guard (`--output-file` / `--force-tty`) and structured errors on `stderr`.

### 2.3 Companion CLI Description Formats
`clispec` is the agent runtime contract; `cli-anything` also generates companion specs from the same IR:
- **[`jdx/usage`](https://usage.jdx.dev/) (`.usage.kdl`)**: Single-source KDL spec powering `mise`, shell completions (bash, zsh, fish, nushell, PowerShell), man pages, and Markdown docs.
- **OpenCLI (`opencli.json`)**: OpenAPI-style complete CLI surface metadata.
- **`carapace-spec` & Fig**: Multi-shell dynamic value completion specs.
- **TOON (`-o toon`)**: Token-Oriented Object Notation for ultra-low-token tabular LLM outputs (30–60% fewer tokens than JSON on uniform arrays).

### 2.4 Minimal-Token Agent Skills ([`agentskills.io`](https://agentskills.io/))
Lessons from `agentskills.io`, Anthropic's Skill Authoring Guide, `morluto/rea`, `erkamyaman/rust-anything`, and `ItamarZand88/CLI-Anything-WEB`:
- **Catalog startup cost**: Only frontmatter `name` + `description` loads initially (~50–80 tokens). Must trigger accurately without fluff.
- **Body token economy ("fewest words possible")**: Keep `SKILL.md` <= **180–250 words** (~300–450 tokens). Never duplicate `--help` or `schema` flag listings in `SKILL.md` — that causes both token bloat and drift!
- **Progressive disclosure**:
  1. Level 0 (Always in system prompt): YAML frontmatter (~60 tokens).
  2. Level 1 (Activated): Compact `SKILL.md` — install/auth 1-liner, compact command matrix (`cmd | effects | purpose`), 3–5 canonical recipes, gotchas, and pointer to `<cli> schema <cmd>`.
  3. Level 2 (On demand): `<cli> schema <subpath>` for exact typed flags/outputs + `references/*.md` for multi-step workflows or protocol edge cases.
- **Never-stale invariant**: `SKILL.md` is generated directly from the verified CLI IR and gated by `cli-anything skill-lint` (word cap, token cap, zero unknown commands, every recipe executed against replay cassettes).

---

## 3. Tooling Stack Adopted from Reference Projects

| Domain | Rust Crates / External Tools Used by Reference Ecosystem | Adopted in `cli-anything` |
| :--- | :--- | :--- |
| CLI & Schema | `clap` 4 (derive), `clap_complete`, `serde`, `serde_json` (`preserve_order`, `float_roundtrip`), `schemars`, `jdx/usage`, `clispec` scorer | First-class in both `cli-anything` and every generated CLI |
| HTTP / Wire / TLS | `hyper`, `h2`, `h3`, `quinn`, `rustls`, `tokio`, `reqwest`, `tungstenite` (WS), `eventsource-stream` (SSE), `flate2`/`brotli`/`zstd`, `cookie_store` | Exact header casing/ordering, HTTP/1.1/2/3 framing, ALPN, compression, SSE/WS, multipart |
| Binary / Serialization | `prost` / `prost-reflect` (Protobuf), `tonic` (gRPC), `rmp-serde` (MsgPack), `ciborium` (CBOR), `plist`, `zip`, `object` | Wire-faithful decoding and re-encoding of binary protocols |
| Static Analysis | `oxc_parser` / `oxc_ast` (JS/TS — used by both `craft-anything` and `rust-anything`), `tree-sitter`, `regex`, `aho-corasick` | Pure-Rust, WASM-safe static endpoint/schema extraction from bundles |
| Capture & Runtime Bridges | Built-in Rust MITM dev proxy (`hudsucker`/`rcgen`), HAR 1.2, PCAP/pcapng (`pcap-parser`), Playwright/CDP, ADB (`adb`), Apple simctl/plist, D-Bus (`zbus`), optional external engines with SHA-256 pins (mitmproxy, jadx, Ghidra in authorized-deep mode) | Plug-in provider architecture (`L3`) with strict Clean-Room vs Authorized-Deep policy |
| Verification & Testing | `trycmd` / `snapbox`, `wiremock` / built-in replay proxy, `proptest`, cassette SHA-256 digests (`*.cases.json`), `cargo-deny`, `xtask` | Automated wire-diff, shadow, drift, and mutation `selftest` gates |
| Credentials & Safety | `keyring` (OS keychain), `zeroize`, `secrecy`, `chmod 600` atomic credential store, secret scrubber (`xtask secrets`) | Zero secrets in `argv`, cassettes, or git history |
| Agent & Plugin Interop | MCP stdio (`rmcp` / JSON-RPC 2.0), ACP coding-agent bridge, WASM Component Model (`wasmtime` + `plugin.wit`, feature-gated) | Dual CLI + MCP runtime and extensible plugin ecosystem |
