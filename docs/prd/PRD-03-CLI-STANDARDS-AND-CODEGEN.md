# PRD-03: CLI Standards (`clig` + `clispec` v0.3 + `usage` + OpenCLI) & Rust Code Generation

| Field | Value |
| :--- | :--- |
| **Document ID** | `PRD-03` |
| **Parent** | [PRD-00 Master](PRD-00-MASTER.md) |
| **Primary Crates** | `cli-anything-ir` (L0), `cli-anything-codegen` (L2), `apps/cli-anything` (L5) |
| **Primary Standards** | [`clig.dev`](https://clig.dev/), [`clispec.dev`](https://clispec.dev/) v0.3 (with v0.2 export), [`maci0/gauntlet`](../research/GAUNTLET-STANDARDS.md) CLI/contract standards, [`jdx/usage`](https://usage.jdx.dev/), OpenCLI, `carapace-spec` |

---

## 1. Objective

Compile any verified `TargetSpec` IR via **100% deterministic pure-Rust codegen** (zero LLM calls) into a **standalone, zero-dependency, idiomatic Rust CLI binary** (`clap` 4) that simultaneously delights human terminal users and achieves **100/100 conformance** on AI-agent CLI standards (`clig.dev` + `clispec` v0.3 + `maci0/gauntlet`), while emitting companion specs (`usage.kdl`, `opencli.json`, shell completions), golden contract tests, and an embedded MCP stdio server from the exact same typed command surface.

---

## 2. Generated CLI UX & Standards Contract

### 2.1 Global Flags & Output Contract
Every generated CLI includes a canonical global argument surface placed before (and optionally after) subcommands:

| Flag | Short | Type | Default | Semantics |
| :--- | :--- | :--- | :--- | :--- |
| `--output` | `-o` | `auto \| text \| json \| ndjson \| yaml \| toon` | `auto` | `auto` -> `text` on TTY, `json` when piped. Explicit `-o text` ALWAYS wins (with ANSI stripped when piped). Hidden `--json` alias maps to `-o json` (`--json` combined with conflicting `-o text`/`-o auto` is a `usage` error; `--json=false` does not request JSON). If a target CLI already binds `-o` to destination path, automatically switches canonical flag to `--format` and declares it in `global_args`. |
| `--profile` | `-p` | `string` | `default` | Selects isolated auth/config profile (`<CLI>_PROFILE`). |
| `--quiet` | `-q` | `bool` | `false` | Suppresses non-error diagnostics on `stderr`. |
| `--verbose` | `-v` | `count` | `0` | Increases structured diagnostics on `stderr` (never leaks secrets). |
| `--no-color` | — | `bool` | `false` | Disables ANSI escapes (also honors `NO_COLOR`—any non-whitespace value wins over `CLICOLOR_FORCE`/`FORCE_COLOR`—and `TERM=dumb`). |
| `--no-input` | — | `bool` | `false` | Forces non-interactive refusal even on a TTY (identical to non-TTY). |
| `--read-only` | — | `bool` | `false` | Hard policy rail (`<CLI>_READ_ONLY=1`): refuses any command with `effects != "read_only"` before network execution (`policy_denied`, exit `10`). |
| `--timeout` | — | `duration` | `30s` | Per-request / overall command timeout. |
| `--max-bytes` | — | `integer` | `65536` | Agent output guard: spills oversized structured stdout to temp file and prints compact summary + path pointer + `--fields` hint. |

### 2.2 `clispec` v0.3 Three-Axis Command Contract
Every generated subcommand explicitly declares its three axes in `<cli> schema`:

1. **`output_kind`**:
   - `data` (default): Structured document. Single resources emit `{...}`; collections emit `{"items": [...], "total": ..., "next_cursor": ..., "truncated": ...}`.
   - `stream`: Unbounded incremental records (`stream_format: "ndjson"`), flushed immediately line-by-line (for SSE, WebSocket feeds, logs, tailing). Supports `--since` / `--tail` / `--max-events`.
   - `opaque`: Raw binary/artifact bytes (`media_type: "image/png"`, `"application/pdf"`, completions). Writes exact raw bytes to `stdout` untouched even with `-o json`; refuses dumping binary to an interactive TTY unless `--output-file <path>` or `--force-tty` is passed; STILL emits structured JSON errors to `stderr` on failure!
2. **`effects`**:
   - `read_only`: Safe to cache, parallelize, and auto-approve.
   - `idempotent`: Safe to retry; converges to desired state; emits `"changed": true|false` in structured output; emits `conflict` (exit `5`) if resource exists with conflicting configuration.
   - `non_idempotent`: Repeats cause additional side effects; wires `--idempotency-key` (`idempotency_key_arg`) when upstream supports it, or explicitly documents `retry_note` in schema.
   - All mutating commands (`idempotent` and `non_idempotent`) support **`--dry-run`** returning a structured preview of the exact wire request(s) (with secrets redacted).
   - Destructive commands (`delete`, `destroy`, `revoke`, `publish`, `send`) declare `confirmation_bypass_arg: "--yes"`, prompt only on TTY, and **fail safe without TTY** with `confirmation_required` (exit `6`).
3. **`cardinality`** (required on `data` commands):
   - `single`: One record/document.
   - `bounded`: Closed/caller-bounded list (for example profiles, auth status).
   - `unbounded`: Growing collection -> MUST wire `pagination` (`cursor` with `--cursor`/`--limit`/`next_cursor`, or `offset` with `--offset`/`--limit`) AND `--fields` (`fields_arg`), and MUST emit in-band `total`, `next_cursor`, or `truncated: true`.

### 2.3 Canonical Error Kind -> Exit Code Table
Single `ErrorKind` enum in `cli-anything-evidence` (and generated `src/error.rs`) drives BOTH runtime exit codes AND `schema.errors` (zero drift possible, zero overlap with declared outcomes):

| `kind` | Exit Code | `retryable` | When Emitted |
| :--- | :---: | :---: | :--- |
| *(outcome)* | `1` | — | Declared non-error outcome (`diff_found`, `drift_found`, `check_failed` — written to `stdout` with no error envelope) |
| `usage` | `2` | `false` | Invalid flags, failed input validation, malformed JSON/path traversal, `NO_TUI` refusal |
| `auth` | `3` | `false` | Missing/expired credentials after bounded 3-step refresh |
| `not_found` | `4` | `false` | Resource does not exist (HTTP 404 / gRPC NOT_FOUND) |
| `conflict` | `5` | `false` | State conflict or ETag mismatch (HTTP 409 / 412) |
| `confirmation_required` | `6` | `false` | Destructive command run without TTY and without `--yes` |
| `tty_required` | `7` | `false` | Inherently interactive command (`repl`, interactive login) run without TTY |
| `rate_limit` | `8` | `true` | HTTP 429 or local shared rate-limit bucket active (`details.retry_after_secs`) |
| `network` | `9` | `true` | DNS/TCP/TLS/timeout error (ONLY marked `retryable: true` if `effects != non_idempotent` or idempotency key supplied!) |
| `policy_denied` | `10` | `false` | Blocked by `--read-only` or `CleanRoom` policy boundary |
| `bot_challenge_required` | `11` | `false` | Upstream returned CAPTCHA/WAF challenge; instructs human operator |
| `attestation_unsupported` | `12` | `false` | Upstream requires device attestation or DRM |
| `internal` | `13` | `false` | Unexpected internal failure or unrecoverable upstream 5xx after retry exhaustion |
| `locked` *(R4 runtime)* | `75` | `true` | Workspace or refresh lock held by another process (`EX_TEMPFAIL`) |
| `interrupted` *(R4 runtime)* | `130` | `false` | Terminated by `SIGINT`/`SIGTERM` (long-running loops use staged `SIGINT`: 1st graceful finish, 2nd terminate, 3rd force-kill; `SIGTERM` stops immediately) |

- **Error Formatting**:
  - In `text` mode (human TTY): clean human-readable `Error: <message>\nHint: <hint>` on `stderr` (never raw JSON!).
  - In structured mode (`-o json`, `-o ndjson`, `-o yaml`, `-o toon`, or piped `auto`): single-line JSON envelope as the **last line of `stderr`** (sanitizing control characters and flattening embedded newlines):
    ```json
    {"error":{"kind":"confirmation_required","message":"Deleting todo '42' requires confirmation","hint":"Re-run with --yes or preview with --dry-run","retryable":false,"exit_code":6}}
    ```

### 2.4 Built-In Universal Subcommands (Shipped in Every Generated CLI)
Every generated CLI includes:
- `<cli> schema [command path...]` — Zero-auth, zero-config, zero-network `clispec` v0.3 JSON document (supports `--clispec-version 0.2` and subtree filtering). Explicitly advertised in root `--help`.
- `<cli> version` — Reports `name`, `version`, and `build_mode` (`plain` vs `debug`/`asan`/`coverage`) in both text and JSON so measurements from instrumented builds never read alike to release builds.
- `<cli> auth login | status | logout | profiles` — Profile-scoped auth management (never accepts secrets via `argv`; supports `--token-stdin`, env vars, OS keyring, `chmod 600` encrypted fallback, cross-platform `flock` + in-process registry single-flight refresh lock).
- `<cli> doctor` — Checks binary version, config paths, keyring backend, auth status (masking secrets as `(set)`), connectivity (read-only), and skill sync status.
- `<cli> mcp-serve [--families <list>]` — Exposes the exact same command registry over MCP JSON-RPC 2.0 stdio so MCP-only agents share 100% parity with shell agents.
- `<cli> completions <bash|zsh|fish|powershell|elvish>` — `output_kind: "opaque"`, `media_type: "text/plain"`.
- `<cli> usage-spec` — Emits `jdx/usage` KDL specification (`output_kind: "opaque"`).

### 2.5 Gauntlet CLI Contract, Pipe, NDJSON, Accessibility & Privacy Guarantees
Adopted directly from [`maci0/gauntlet`](../research/GAUNTLET-STANDARDS.md) for both `apps/cli-anything` and generated CLIs:
1. **Pre-Parse JSON Intent & Pipe Truthfulness**: Pre-scan raw `argv` (`jsonRequested`, stopping at `--` and handling `-ojson`, `--output=json`, `--json=false`, multi-byte UTF-8 safely) so flag parse failures STILL emit a valid JSON error envelope on the last line of `stderr`. A late fatal write error (`EPIPE` / closed pipe) overwrites earlier warnings (`replaceExit`) so the envelope matches the real failure, and write failures are reported once (never duplicated on deferred flush).
2. **Schema Default Value Safety**: Derive schema types from typed parser definitions; never emit `NaN`/`±Inf`; omit integer defaults outside `±2^53` (float64 JSON round-trip boundary); format duration defaults in the exact syntax the CLI flag parser accepts (`30s`, `5m`, `0s`).
3. **Bounded NDJSON Streaming**: Cap partial lines without `\n` at `1 MiB` (`ndjsonPendingMax`) with $O(n)$ newline scanning and byte-identical split-write vs one-shot output.
4. **No-TTY / No-TUI / Accessibility**: Honor `<CLI>_TUI` / `NO_TUI` (refusing alt-screen widgets before terminal probes with exit `2` naming the env var and flag alternative, WCAG 2.2 AA SC 1.3.1), `NO_COLOR` (winning over `CLICOLOR_FORCE`/`FORCE_COLOR`), and motion precedence (`<CLI>_NO_ANIMATION` > `NO_MOTION` > `REDUCED_MOTION`). Keep core/headless crates free of TUI dependencies.
5. **Env-Var Surface Discipline & Zero Ambient Telemetry**: Every `std::env::var`/`var_os`/`clap(env=...)` read is documented in `--help`, `docs/CLI.md`, `.env.example`, and golden contract snapshots—or justified in an explicit internal allowlist (`PATH`, `HOME`). Zero telemetry connections are made by default; opt-in OTLP/Prometheus refuses unencrypted auth headers to non-loopback hosts and unknown `OTEL_*` variables loudly at startup.

---

## 3. Generated Rust Project Architecture

Every generated CLI is a clean, human-readable, maintainable Rust crate (never unreadable macro soup):

```text
generated/<cli-name>/
├── Cargo.toml               # Edition 2024, unsafe_code = "forbid", minimal release deps, LTO/strip profile
├── README.md                # Crisp human quickstart
├── src/
│   ├── main.rs              # Signal setup, pre-parse jsonRequested, clap parse, dispatch, exit code mapping
│   ├── cli.rs               # Clap 4 derive definitions (noun-verb subcommands, global args)
│   ├── schema.rs            # Compile-time clispec v0.3 generator + subtree filter (zero I/O)
│   ├── output.rs            # TTY resolution, text table / JSON / bounded NDJSON / YAML / TOON / --fields / --max-bytes
│   ├── error.rs             # Typed ErrorKind enum -> exit_code + replaceExit structured stderr envelope
│   ├── auth.rs              # Profile manager, keyring/chmod-600 store, flock + in-process single-flight refresh lock
│   ├── wire.rs              # Ordered-header wire client, clock/RNG test hooks, shared rate-limit bucket, dry-run
│   ├── client.rs            # Typed resource methods generated from TargetSpec IR
│   ├── models.rs            # Strongly-typed serde structs (preserve_order, float_roundtrip)
│   ├── mcp.rs               # Embedded MCP stdio dispatcher sharing client + error contracts
│   └── commands/            # Thin handlers per resource group
├── tests/
│   ├── wire_replay.rs       # Offline replay against cassettes/ verifying byte & semantic wire parity
│   ├── clispec_conformance.rs # Automated Core + Capability conformance suite
│   └── contract.rs          # Golden snapshots pinning flags, commands, defaults, exit codes & env vars
├── specs/
│   ├── clispec.v0.3.json
│   ├── usage.kdl
│   └── opencli.json
└── skills/<cli-name>/
    ├── SKILL.md             # <= 200 words, token-budget verified
    └── references/
```

---

## 4. Built-In Conformance Scorer (`cli-anything score <binary>`)

Inspired by `rvben/clispec`'s `clispec score` and `maci0/gauntlet`'s `contract_test.go` + `pipe_exit_test.go`:
Validates BOTH static and runtime compliance on ANY CLI binary on `$PATH`:

1. **Static Schema Validation (3 layers)**:
   - **JSON Schema layer**: Validates `<binary> schema` against `clispec` v0.3 structural rules, rejecting `NaN`/`±Inf`, unsafe integer defaults past `±2^53`, and unparseable duration defaults.
   - **Referential Integrity layer**: Verifies every `fields_arg`, `pagination.*_arg`, `confirmation_bypass_arg`, and `idempotency_key_arg` exists in `args` or `global_args`; verifies zero exit-code overlap between `errors` and `outcomes`; verifies `output_kind` key exclusivity (`cardinality`/`pagination` only on `data`, `stream_format` only on `stream`, `media_type` only on `opaque`); verifies every `data` command declares `output_fields` or `stdout_schema`; rejects retired `subcommands`/`command_layout` keys.
   - **Advisory Lint layer**: Flags wide `output_fields` (>10 fields) lacking `--fields`, `non_idempotent` commands lacking `idempotency_key_arg`, `idempotent` commands lacking `conflict` error kind, or shared exit codes across error kinds.
2. **Runtime Behavioral Probing**:
   - Runs `HOME=<empty_tmp> <binary> schema` with zero network/config -> verifies valid JSON, exit `0`, zero files written.
   - Checks root `--help` mentions `schema` and `version` carries `build_mode`.
   - Probes `-o json`, `-o text` (piped: zero ANSI escapes!), piped default auto-JSON, pre-parse invalid-flag JSON stderr envelope on last line matching exit `2`, closed-pipe (`EPIPE`) once-only error reporting, non-TTY refusal on destructive command (`confirmation_required`), `NO_TUI` pre-terminal refusal, `opaque` command raw bytes invariance under `-o json`, and zero outbound telemetry when env vars are unset.
3. **Scorecard Output**: Returns a 0–100 score + per-check pass/fail/warn JSON report (`cli-anything score --strict` exits `1` on any failure or warning).
