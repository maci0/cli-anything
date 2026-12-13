# `maci0/gauntlet` Engineering Standards Synthesis

> Comprehensive extraction of the CLI, contract, security, determinism, resilience, privacy, and supply-chain standards enforced in [`github.com/maci0/gauntlet`](https://github.com/maci0/gauntlet) and how `cli-anything` adopts them across both the compiler itself and every generated Rust CLI.

---

## 1. Why `maci0/gauntlet` Sets the Bar

`maci0/gauntlet` is a local CLI that dispatches specialized review prompts to coding agents while treating every boundary—command-line flags, environment variables, stderr envelopes, pipes, lockfiles, crash checkpoints, untrusted workspace files, telemetry, dependencies, and release binaries—as a mechanically tested contract. Its engineering discipline complements `rea`, `craft-anything`, `rust-anything`, `CLI-Anything`, `clig.dev`, and `clispec` v0.3 by closing the gap between "implements the spec" and "survives hostile inputs, crashes, parallel agents, broken pipes, screen readers, and supply-chain attacks without silent drift."

Two overarching principles anchor the adoption in `cli-anything`:

1. **The Determinism-First Mandate**: Every stage of `cli-anything` that can be pure deterministic Rust MUST be pure deterministic Rust—parsing, protocol framing, route/schema/auth synthesis, AST and mobile/desktop package extraction, codegen, `SKILL.md` compilation, offline replay, wire diffing, `clispec` scoring, `skill-lint`, drift detection, checkpointing, locking, and verification gates. The core pipeline requires zero LLM calls, zero API keys, and zero network access. Optional agent refinement (`cli-anything refine --agent`) is strictly bounded behind deterministic verification gates, and agents may never weaken, bypass, or redefine a gate.
2. **Every Contract Is Mechanically Pinned**: Flags, subcommands, default values, exit codes, environment variables, package dependency edges, direct-dependency import sites, CI workflow pins, release tags, and documentation claims are verified by automated tests—never left to manual discipline.

---

## 2. Core Engineering Standards from `maci0/gauntlet`

### 2.1 Determinism-First Architecture & Simulation Seams
- **Source**: `internal/prompt/prompts/dst-review.md`, `bench-review.md`, `cmd/gauntlet/clispec.go` (`writeVersionJSON`), `cmd/gauntlet/buildmode_test.go`.
- **Standard**:
  - Separate deterministic core logic from nondeterministic edges (clock, RNG, filesystem, network). Inject a central clock, a single seeded RNG (strictly confined to test/replay mode; production secrets/nonces ALWAYS use OS CSPRNG), and I/O ports so the same code path runs in production and offline replay.
  - Eliminate hidden nondeterminism: never iterate unordered hash maps when emitting code, schemas, wire headers, or diffs (use `BTreeMap` / ordered `Vec`); never depend on PID, hostname, wall clock, or locale in core synthesis/codegen.
  - Verify determinism mechanically by running seeded operations twice and diffing outputs byte-for-byte.
  - Emit `build_mode` beside `version` in both text and JSON output (for example `plain`, `debug`, `coverage`, `asan`) so measurements or bug reports from debug/sanitized builds never read identically to stripped release builds.

### 2.2 Bidirectional CLI Contract Snapshots & Schema Safety
- **Source**: `cmd/gauntlet/contract_test.go`, `cmd/gauntlet/clispec.go` (`flagArg`, `durationSpelling`, `cmdSchema`), `cmd/gauntlet/clispec_test.go`, `cmd/gauntlet/help_names_test.go`.
- **Standard**:
  - Pin the public CLI surface in golden snapshot tests: `goldenFlagNames` (long + short), `goldenCommands`, `goldenFlagDefaults`, `goldenExitCodes`, and `goldenEnvVars`.
  - Check **both directions**: registered parser definitions match help tables, `schema`, `docs/CLI.md` tables, and `.env.example`, so neither undocumented knobs nor stale doc entries survive CI.
  - Moving a flag's default value is a consumer-visible contract change, not an internal detail (`TestFlagDefaultsMatchTheContract`).
  - **Schema Value Safety (`clispec.go`)**:
    - Derive schema argument types from the flag's actual value type, never heuristically from string spelling.
    - Never emit `NaN` or `±Inf` float defaults.
    - Never emit integer defaults outside `[-(2^53), 2^53]` (or `0..=2^53-1` for unsigned) that silently corrupt when a JS/float64 JSON consumer parses them; omit or encode as string instead.
    - Render duration defaults in the exact syntax the CLI flag parser accepts (`30m`, `1h`, `45s`, `0s`; clamp negative defaults to `0s`) so any caller feeding the published default back into the CLI succeeds.
  - **No Accidental Public API (`TestNoAccidentalPublicPackages`)**: Keep non-API internals private (`internal/` in Go; strict `L0..L5` crate DAG + minimal `pub` exports in Rust) so internal refactors never break external consumers.

### 2.3 Pre-Parse JSON Intent, Pipe & Exit-Code Hygiene
- **Source**: `cmd/gauntlet/clispec.go` (`jsonRequested`, `noteExit`, `replaceExit`, `failExit`, `writeExitEnvelope`), `cmd/gauntlet/pipe_exit_test.go`, `cmd/gauntlet/pipe_feed_test.go`, `cmd/gauntlet/signals.go`, `docs/CLI.md`.
- **Standard**:
  - **Pre-parse JSON detection (`jsonRequested`)**: Scan raw `argv` (stopping at `--`, handling `-o json`, `-ojson`, `--output=json`, `--json`, `--json=false`, and avoiding slicing multi-byte UTF-8 short flags) BEFORE full parsing completes. Even on invalid flags or unknown subcommands, if the caller asked for JSON, emit the single-line JSON error envelope as the **last line of `stderr`**.
  - **Envelope truthfulness (`replaceExit`)**: When an earlier warning occurs and a later fatal write error (such as `EPIPE` / closed pipe) causes the non-zero exit, overwrite the exit record so the JSON error envelope names the failure that actually terminated the command—never a stale earlier warning.
  - **Once-only write-failure reporting (`pipe_feed_test.go`)**: If writing output fails and prints its diagnostic + JSON envelope, deferred stream flushes MUST NOT emit a second conflicting error sentence for the same broken pipe.
  - **Strict peeled-positional rules (`pipe_exit_test.go`)**: Subcommands that accept an optional leading word (`schema <cmd>`, `show <id>`, `resume <id>`) MUST enforce uniform `--help`/`--version` and stray-argument rejection (`show <id> --help` is a usage error, never silently printing help over an invalid invocation).
  - **Non-overlapping exit codes & staged signals**: Keep declared non-error outcomes (`1`), typed errors (`2..=13`), lock contention (`75` / `EX_TEMPFAIL`, retryable), and signal interruption (`130`) completely disjoint. Use staged `SIGINT` for long-running loops (1st graceful finish, 2nd terminate, 3rd force-kill) and immediate termination on `SIGTERM`.

### 2.4 Argument, Secret, Identity & Control-Character Redaction
- **Source**: `cmd/gauntlet/args_redaction_test.go`, `cmd/gauntlet/redactcontrol_join_test.go`, `cmd/gauntlet/privacy_test.go`, `internal/runx/runx.go`, `internal/normalize/normalize.go`, `docs/THREAT_MODEL.md`.
- **Standard**:
  - **Targeted `argv` credential redaction**: Replace secret tokens in recorded `argv` (issued prefixes like `ghp_`, values following `--api-key`/`--key`/`--token`, and URL userinfo `https://user:pass@host/path` -> `https://host/path`) in place while preserving surrounding command structure AND preserving non-secret flags that merely contain the word "token" (`--token-budget`, `--max-tokens`).
  - **Control-character join-bypass defense (`redactcontrol_join_test.go`)**: Strip/sanitize ASCII/Unicode control bytes BEFORE secret/email redaction (or run redaction idempotently until fixed point after display sanitization) so an attacker or untrusted log line cannot smuggle `tok\x1fen=secret` or `alice@\x120example.com` past the redactor and have display sanitization rejoin it into a live credential. Verify idempotency: `redact(redact(x)) == redact(x)`.
  - **Identity & path privacy in exports (`privacy_test.go`)**: Shorten `$HOME` prefixes to `~/` and redact `user@host` / email addresses in free-text events, audit trails, journals, and JSON exports (`runs --json`) without mutating internal directory-matching keys.
  - **Route-only HTTP access logs (`THREAT_MODEL.md`)**: When serving local replay/dev/web HTTP endpoints, log only `(method, matched_route_pattern, status, duration_ms)`—never raw request paths or query strings that may carry `?token=`.

### 2.5 Crash-Resumable JSONL Journals, Checkpoints & Cross-Platform Lockfiles
- **Source**: `cmd/gauntlet/checkpoint.go`, `checkpoint_planted_test.go`, `checkpoint_busy_test.go`, `locks_test.go`, `internal/journal/journal.go`, `internal/runner/lock.go`, `internal/safefile/safefile.go`, `internal/safefile/safefile_unix.go`.
- **Standard**:
  - **Atomic durable state writes**: Create private directories (`0o700`) with ancestor `fsync`, write state files (`0o600`) to a sibling temp file, `fsync` the file, atomically `rename`, and `fsync` the parent directory.
  - **Guarded regular-file opens (`safefile.OpenRead`)**: NEVER `lstat` followed by `open` (TOCTOU symlink race). Open untrusted or workspace-reachable files (checkpoints, lockfiles, configs, custom prompts) with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `fstat` the open descriptor to verify `S_IFREG`, and only then clear `O_NONBLOCK`. This atomically defeats symlinks, device nodes, and planted FIFOs that would otherwise hang the CLI indefinitely.
  - **Cross-platform lockfile parity (`internal/runner/lock.go`)**: Pair OS `flock` with an **in-process realpath lock registry**. On Linux `flock` binds to the open file description (conflicting within the same process), while on macOS it binds to the process (silently succeeding on a second open in the same process). The in-process registry makes `Acquire` behave identically on Linux and macOS. Always set `O_CLOEXEC` so child processes cannot inherit the lock fd, keep lock notes bounded (`<= 120` runes) and display-sanitized, and use mode `0o600`.
  - **Self-healing bounded JSONL journals**: Store per-run event streams in date-sharded JSONL (`runs/YYYY-MM-DD/<run-id>.jsonl`) as the source of truth with a fast flat `index.jsonl` rebuilt automatically after crashes. Bound disk growth via explicit retention (`--keep-runs`, default `200`, moving evicted journals to `pruned/`). Non-load-bearing journal write failures degrade to a recorded warning rather than failing a completed user operation.
  - **Resilience to corrupt state**: Saturate loop/reload counters (`saturating_add`) on corrupt checkpoints rather than wrapping negative (`TestHandoffLoopsAndReloadsSaturate`); normalize names with Unicode NFC and sort busy/displayed paths with consistent collation (`TestBusyDirNamesFirstBusyByCollation`).

### 2.6 Bounded NDJSON Streaming & Subprocess Containment
- **Source**: `cmd/gauntlet/ndjson_bound_test.go`, `cmd/gauntlet/clispec.go` (`ndjsonText`), `internal/runx/runx.go`.
- **Standard**:
  - **Bounded partial-line NDJSON (`ndjsonPendingMax = 1 MiB`)**: A streaming producer emitting bytes without `\n` MUST NOT grow the line buffer without bound. Past `1 MiB`, drain oldest chunks as JSON records and compact once; track the `scanned` offset to stay $O(n)$ (avoiding quadratic rescans on large chunks); verify split writes emit byte-for-byte identical NDJSON to one-shot writes.
  - **Subprocess isolation (`internal/runx`)**: Every spawned child (optional external inspector, coding agent, git/gh helper) runs in its own OS process group so deadline kills reap the entire tree; enforce a bounded pipe-drain grace (`WaitGrace = 10s`) so a grandchild holding stdout/stderr cannot hang the caller; capture output through a thread-safe bounded `Writer` that discards past `Limit` (avoiding child pipe deadlock) while setting a `Capped()` flag so callers can reject truncated output explicitly.
  - **Absolute-only `PATH` hygiene**: Reject cwd-relative entries (`.`, empty segment) from `PATH` when resolving external executables.

### 2.7 Privacy, Zero Ambient Telemetry & Strict Opt-In Export
- **Source**: `cmd/gauntlet/privacy_test.go`, `internal/telemetry/privacy_test.go`, `docs/CLI.md`, `docs/TOKEN_TELEMETRY.md`.
- **Standard**:
  - **Zero telemetry by default**: Unset telemetry env vars make zero network connections (deliberately NOT defaulting OTLP to `localhost`).
  - **Fail-loud telemetry validation**: If opt-in OTLP/Prometheus variables are configured, refuse unencrypted `http://` + auth headers (`OTEL_EXPORTER_OTLP_HEADERS`) to non-loopback hosts; refuse unsupported `OTEL_*` variables instead of silently ignoring them; refuse ambiguous off-switches (`OTEL_SDK_DISABLED=1` fails loudly; only exact `true`/`false`/`0`/`no`/`off` accepted); bind local metrics strictly to `127.0.0.1`; report configured secrets as `(set)` in `doctor`, never their values.
  - **Low-cardinality, identity-free telemetry**: Never key metric series or spans on raw usernames, hostnames, `$HOME` paths, or arbitrary user-supplied strings.
  - **Measure or say nothing (`TOKEN_TELEMETRY.md`)**: Report exact measured counts or omit the figure—never fabricate interpolated metrics.

### 2.8 Environment Variable Surface Discipline
- **Source**: `cmd/gauntlet/env_surface_test.go`, `cmd/gauntlet/contract_test.go`.
- **Standard**:
  - Run a static source/AST audit walking every non-test source file for environment reads (`std::env::var`, `std::env::var_os`, `clap(env = ...)` — equivalent to Go's `os.Getenv` / `os.LookupEnv` across literals, constants, and ranged slices).
  - Fail CI if ANY read environment variable is missing from help output, `docs/CLI.md`, `.env.example`, and the golden contract list—unless explicitly listed with a written security/internal rationale in an allowlist (`PATH`, `HOME`, internal reload handoff).
  - Fail the audit itself if zero env reads are found (guards against a silently broken AST scanner!).

### 2.9 Planted-Fault Testing & Executable Runbooks
- **Source**: `cmd/gauntlet/checkpoint_planted_test.go`, `cmd/gauntlet/restorerecipe_test.go`, `cmd/gauntlet/backuprecipe_test.go`, `cmd/gauntlet/threatmodel_test.go`.
- **Standard**:
  - **Never silently skip a planted-fault gate**: As `checkpoint_planted_test.go` states, *"a skipped gate reads as a passed planted-node refusal."* Plant concrete adversarial inputs (FIFOs, symlinks, truncated JSONL tails, max-int handoffs, control-char-joined secrets, broken pipes) and fail hard if the test harness cannot construct them or if the gate fails to reject them.
  - **Execute documented operational recipes verbatim**: Extract backup/restore and setup recipes from docs and execute them in tests—including running restore **twice** into the same directory to prove idempotency (`restorerecipe_test.go`).
  - **Verify doc-to-code pointers**: Assert that file/line/target references in `THREAT_MODEL.md` and docs actually exist in the tree (`threatmodel_test.go`, `makefile_test.go`).

### 2.10 No-TTY, No-TUI & Accessibility Safety
- **Source**: `cmd/gauntlet/tui_notui_test.go`, `cmd/gauntlet/pick_notui_test.go`, `cmd/gauntlet/layout_test.go`, `internal/prompt/prompts/a11y-review.md`, `docs/CLI.md`.
- **Standard**:
  - **Explicit No-TUI guard**: Honor `<CLI>_TUI` / `NO_TUI` (and `--no-input`) BEFORE probing the terminal, refusing alternate-screen/repainted widgets with exit code `usage` (`2`) while naming both the env var and the non-interactive flag alternative (screen-reader safety, WCAG 2.2 AA SC 1.3.1).
  - **Color & Motion env precedence**: Honor `NO_COLOR` (any non-whitespace value, including `0`/`false`, disables color and wins over `CLICOLOR_FORCE`/`FORCE_COLOR`) and motion controls (`<CLI>_NO_ANIMATION` > `NO_MOTION` > `REDUCED_MOTION`).
  - **Headless dependency isolation**: Enforce via workspace layering (`cargo xtask layers`) that core/headless crates NEVER depend on TUI/UI crates.

### 2.11 Checksummed Releases, Reproducible Builds, SBOM & Supply-Chain Hygiene
- **Source**: `internal/selfupdate/selfupdate.go`, `internal/sbom/sbom.go`, `cmd/gauntlet/deps_test.go`, `cmd/gauntlet/ci_test.go`, `cmd/gauntlet/dependabot_test.go`, `.github/workflows/release.yml`, `AGENTS.md`.
- **Standard**:
  - **Verified installs & self-updates**: Verify downloaded artifacts against `checksums.txt` using constant-time SHA-256 comparison (`sha256sum -c`) BEFORE executing or atomically replacing any binary; strictly validate `owner/repo` identifiers before constructing release URLs.
  - **Release tag & changelog guards**: Refuse releasing tags older than `releases/latest`, tags not reachable from `main`, or tags missing a structured `CHANGELOG.md` section with at least one bullet under an impact heading (`Added`/`Changed`/`Deprecated`/`Fixed`/`Security`; `Removed` is forbidden under `Unreleased` until a major release).
  - **Reproducible builds & pinned ISA**: Verify two builds from separate clean trees produce identical binaries; pin baseline CPU instruction-set targets explicitly so ambient toolchain flags never leak into shipped binaries.
  - **Zero-dependency CycloneDX 1.5 SBOM (`internal/sbom`)**: Generate `sbom.json` from the actual linked build graph using stdlib/workspace metadata alone (a supply-chain artifact must not add third-party supply-chain dependencies), recording exact versions, lockfile hashes, and resolved SPDX licenses.
  - **Dependency containment & hygiene (`deps_test.go`, `ci_test.go`, `dependabot_test.go`)**:
    - Every direct dependency must be a tagged/published release, imported by non-test code (zero unused prod deps), allowed only in declared crate/module containment sites, under an allowlisted SPDX license, and documented in architecture docs.
    - Pin every GitHub Action in `.github/workflows/*.yml` to a full 40-char commit SHA.
    - Pin every fetched external tool (`npx`/`uvx`/`bunx`/`cargo install`) to an exact version and pass `--ignore-scripts` for npm/npx fetches.
    - Configure Dependabot per active ecosystem (`cargo`, `github-actions`) with grouped `minor`/`patch` updates and separate `major` PRs.
    - Run automated vulnerability scans (`cargo audit` / `cargo deny`) on every dependency/workflow/asset touch.

### 2.12 Documentation Density, Living Threat Model & Agent-Rule Hygiene
- **Source**: `AGENTS.md`, `CLAUDE.md`, `internal/prompt/prompts/doc-review.md` (§11–12), `specs-review.md`, `skills-review.md`, `agentrules-review.md`, `docs/THREAT_MODEL.md`.
- **Standard**:
  - **`CLAUDE.md` symlinks to `AGENTS.md`**: Maintain one canonical agent rules file (checked by CI so copies never diverge). Keep it short, load-bearing rules first, with zero restatement of derivable repo structure.
  - **Doc Density (§11) & Anti-Slop Prose (§12)**: Use the fewest words for the same meaning without losing a single constraint, invariant, path, command, status, or decision; ban filler inflation, vague metaphors, and AI-prose tells.
  - **Spec Taxonomy (`specs-review`)**: PRD = product requirements (what and why), RFC = proposal before decision, ADR = decided record with status and superseding links. Never silently weaken a requirement or leave code/spec drift unresolved.
  - **Living Threat Model**: Stamp `docs/THREAT_MODEL.md` with `Last reviewed: <date> against commit <sha>` and check source pointers in CI.
  - **Skill Quality (`skills-review`)**: Optimize descriptions as trigger vocabulary (when to use, not just what it is); verify commands against the actual binary; forbid autonomous instructions that disable sandboxes, confirmation prompts, or gates; mark untrusted external output as data, not instructions.

---

## 3. Complete Catalog of `maci0/gauntlet`'s 71 Review Prompts

`maci0/gauntlet` ships **71 specialized review prompts** (`internal/prompt/prompts/*-review.md`) organized into **14 named sets** (`internal/prompt/sets.go`: `quick`, `standard`, `security`, `frontend`, `backend`, `devops`, `agents`, `shipping`, `3d-graphics`, `gpu-performance`, `cpu-performance`, `game-development`, `build-ci-speed`, `ocd`) plus dynamic sets (`all`, `project`).

Prompts marked **★** directly govern `cli-anything` and/or every CLI `cli-anything` generates:

| Domain | Prompt Stems (`*-review.md`) & Focus |
| :--- | :--- |
| **CLI, Specs, API & SDK** | ★ `cli` (exit codes, stdout/stderr, piping, `--help`, `clispec`), ★ `specs` (PRDs/ADRs/RFCs/clispec drift vs code), ★ `api` (REST/GraphQL/gRPC surface correctness), ★ `sdk` (integrating developer ergonomics), ★ `compat` (path separators, bashisms, endianness, musl vs glibc) |
| **Security, Privacy & Trust** | ★ `sec` (exploitable vulnerabilities & missing controls), ★ `privacy` (PII collection, sharing, retention, deletion), ★ `threat` (attack surface, trust boundaries, living threat model), ★ `authz` (IDOR, unprotected routes, cross-tenant leakage), ★ `config` (precedence, validation, secrets in wrong place), ★ `fuzz` (untrusted-input surfaces lacking fuzz harnesses), ★ `llm` (prompt injection, cost, unvalidated model output) |
| **Determinism, Reliability & State** | ★ `dst` (single-seed byte-for-byte replay, clock/RNG/I/O seams), ★ `idempotency` (safe re-execution under retries/restarts), ★ `error` (silent data loss, misleading behavior, cascading failure), ★ `concurrency` (races, deadlocks, corruption under load), ★ `dr` (backup coverage & proven restore drills), ★ `time` (DST, leap days, monotonic vs wall-clock durations), ★ `resource` (handles, tasks, listeners, unbounded maps), `cache` (stale reads, bleed, stampedes), `db` (schema, queries, migrations), `o11y` (logs, metrics, traces, alerts) |
| **Core Quality, Architecture & Tests** | ★ `code` (maintainability, correctness, simplicity), ★ `arch` (module boundaries, dependency direction, layering), ★ `design` (tradeoffs, data modeling, scale), ★ `functionality` (intended vs actual behavior), ★ `test` (false-confidence tests, missed bugs), ★ `tdd` (red/green/refactor bug fixes), ★ `lint` (strict blocking CI linters), ★ `minimalism` (prove every line is needed), ★ `slop` (dead code, restating comments), ★ `perfectionism` (missing edge cases, shortcuts), `ddd` (bounded contexts, aggregates) |
| **Agent Files, Skills & Docs** | ★ `skills` (triggering, teaching, low token cost, safety), ★ `agentrules` (`AGENTS.md`/`CLAUDE.md` accuracy & token cost), ★ `doc` (code/doc drift, §11 density, §12 anti-slop), ★ `prompt` (review prompt effectiveness) |
| **Build, Release, Supply Chain & DX** | ★ `release` (semver honesty, breaking changes, changelog), ★ `build` (reproducible hermetic builds, pinned toolchain), ★ `deps` (necessity, supply-chain risk, containment, licenses), ★ `pkg` (deb/rpm/containers/artifacts shipped), ★ `dx` (clone to passing tests smoothly), ★ `buildspeed` (compile time, edit-to-result loop), ★ `cispeed` (measured CI time, never skipping gates), ★ `infra` (CI/CD, IaC, env wiring) |
| **Performance, Memory & Numerics** | ★ `perf` (measured algorithms/I/O/startup), ★ `bench` (benchmarks that catch regressions cleanly), ★ `memory` (layout, retention, peak RAM), ★ `numerics` (float precision, truncating casts, negative modulo), `hotpath` (hot-loop cost), `simd` (vector lanes & ISA determinism) |
| **UX, A11y, Unicode & Web/Mobile** | ★ `ux` (user friction & clarity), ★ `a11y` (keyboard, screen readers, contrast, motion, WCAG 2.2 AA), ★ `unicode` (encodings, NFC/NFD, length units), `i18n` (translations, locale formatting), `mobile` (lifecycle, offline, permissions), `webperf` (wire bytes, paint), `uislop` (generic generated UI) |
| **DevOps, Containers & 3D/Games** | `container`, `k8s`, `helm`, `gitops`, `render`, `assetpipe`, `animation`, `gfxassets`, `gpuperf`, `gpubench`, `gamearch`, `gameloop`, `netcode` |

---

## 4. Mapping Table: Where Each Gauntlet Standard Is Enforced in `cli-anything`

| ID | Gauntlet Standard | Scope | Primary Enforcement Layer | Concrete `cli-anything` Mechanism & Milestone |
| :--- | :--- | :--- | :--- | :--- |
| **G-01** | **Determinism-First Pure-Rust Core** (zero LLM in core pipeline; injectable clock/RNG/I/O seams; `BTreeMap`/ordered wire IR; `build_mode` beside `version`) | Both | `compile-time` + `runtime` + `codegen` | Pure-Rust `L0..L5` pipeline (`R0`, implemented); `Vec<(String, String)>` headers + `serde_json` `preserve_order`/`float_roundtrip` (`R0`); clock/RNG test hooks & DST seams (`R2`); `build_mode` in `version` (`R4`). |
| **G-02** | **CLI Contract Snapshots & Bidirectional Sync** (golden flags, commands, defaults, exit codes, env vars; schema value safety `±2^53`/no `NaN`/`Inf`/parser-valid durations) | Both | `gate` (`clispec-conformance`) + `xtask` (`schemas`, `contracts`) + `codegen` | `validate_clispec` 3-layer checker (`R0`, implemented); golden contract tests + bidirectional `docs/CLI.md`/`.env.example` check + `±2^53`/duration-default guard (`R4`). |
| **G-03** | **Pre-Parse JSON Intent, Pipe & Exit-Code Hygiene** (`jsonRequested(argv)`, `replaceExit`, once-only broken-pipe reporting, strict peeled positionals, disjoint exit codes `0`/`1`/`2..13`/`75`/`130`, staged `SIGINT`) | Both | `runtime` + `codegen` + `gate` (`clispec-conformance`) | Disjoint `ErrorKind` `2..=13` vs outcome `1` (`R0`, implemented); pre-parse JSON detection, `replaceExit`, `EPIPE` once-only reporting, exit `75`/`130`, staged `SIGINT` (`R4`). |
| **G-04** | **Argument, Secret, Identity & Control-Char Redaction** (in-place `argv` token scrub preserving `--token-budget`, URL userinfo strip, `$HOME`->`~`, `user@host` scrub, idempotent control-char-before-redaction join defense, route-only HTTP logs) | Both | `runtime` (`cli-anything-wire::redact`) + `codegen` + `gate` (`security-hygiene`) + `xtask` (`secrets`) | Pre-disk cassette scrubber + `xtask secrets` (`R0`, implemented); `argv` redactor, `$HOME`/email export scrubber, control-char join-bypass idempotency suite, route-only replay access log (`R1`/`R4`). |
| **G-05** | **Crash-Resumable JSONL Journals, Checkpoints & Cross-Platform Lockfiles** (atomic temp+`fsync`+rename `0o600`/`0o700`, `safefile` `O_NOFOLLOW\|O_NONBLOCK\|O_CLOEXEC`+`fstat`, `flock`+in-process realpath registry, bounded `--keep-runs` journals, saturating resume counters, NFC collation) | Both | `runtime` (`cli-anything-engine`, generated `auth.rs`) + `codegen` + `gate` (`security-hygiene`) | Single-flight auth refresh lock (`R1`/`R4`); `safefile` guarded opens, cross-platform `flock`+registry, durable checkpoints, bounded JSONL journals (`R1`). |
| **G-06** | **Bounded NDJSON Streaming & Subprocess Containment** (`1 MiB` partial-line cap, $O(n)$ scan, split-write invariance, child process groups, `10s` `WaitGrace`, bounded capture `Writer` with `Capped()`, absolute-only `PATH`) | Both | `runtime` + `codegen` + `gate` (`output-ux`) | Bounded `ResultBudget` (`32 KiB`, `R0`); `1 MiB` NDJSON pending-line cap + split-write tests + isolated subprocess runner (`R1`/`R4`). |
| **G-07** | **Privacy & Zero Ambient Telemetry** (zero default phone-home, no silent `localhost` OTLP default, fail-loud `OTEL_*` validation, TLS required for non-loopback auth headers, `(set)` secret masking, identity-free metrics, "measure or say nothing") | Both | `runtime` + `codegen` + `gate` (`security-hygiene`) | Offline-by-default zero-network core (`R0`, implemented); strict opt-in OTLP/Prometheus guard + privacy regression tests (`R4`/`R5`). |
| **G-08** | **Environment Variable Surface Discipline** (static AST audit of every `std::env::var`/`var_os`/`clap(env=...)` vs help, `docs/CLI.md`, `.env.example`, and allowlist) | Both | `xtask` (`env-surface`) + `gate` (`clispec-conformance`) | Static AST env scanner failing on undocumented knobs or zero-match scanner regressions (`R4`). |
| **G-09** | **Planted-Fault & Mutation Verification + Executable Runbooks** (planted FIFOs/symlinks/corrupt handoffs/control-char secrets/broken pipes/bloated skills; never skip a planted-fault gate; idempotent backup/restore execution in CI) | Both | `gate` (`selftest`) + `xtask` (`ci`) | Wire + clispec + skill mutation `selftest` (`R0`, implemented); planted-FIFO/symlink/pipe/no-TUI/control-char faults + executable backup/restore idempotency tests (`R4`). |
| **G-10** | **No-TTY, No-TUI & Accessibility Safety** (`<CLI>_TUI`/`NO_TUI`/`--no-input` pre-terminal refusal, `NO_COLOR`/`NO_MOTION`/`REDUCED_MOTION` precedence, zero TUI deps in headless crates) | Both | `compile-time` (`xtask layers`) + `runtime` + `codegen` + `gate` (`output-ux`, `clispec-conformance`) | `--no-input` & non-TTY `--yes` refusal + `NO_COLOR` (`R0`, implemented); explicit `NO_TUI`/`NO_MOTION`/`REDUCED_MOTION` contract & headless import guard (`R4`). |
| **G-11** | **Checksummed Release, Reproducible Builds, SBOM & Supply-Chain Hygiene** (constant-time SHA-256 `checksums.txt` check, two-tree repro build, zero-dep CycloneDX 1.5 SBOM, direct-dep containment & unused-dep/license checks, 40-char SHA Actions, exact tool pins + `--ignore-scripts`, Dependabot groups, `CHANGELOG` + tag-ancestry gates) | Both | `compile-time` + `xtask` (`layers`, `deps`, `sbom`, `release-check`) + `codegen` (release workflow templates) | Workspace `unsafe_code="forbid"` + `xtask layers` (`R0`, implemented); SHA-256 pinned external engines (`R5`); CycloneDX 1.5 SBOM, two-tree repro, `xtask deps`, release workflow + checksummed installer (`R6`). |
| **G-12** | **Documentation Density, Skill Quality & Agent-Rule Discipline** (`CLAUDE.md` symlink to `AGENTS.md`, `doc-review` §11–12 density/anti-slop, `skills-review` trigger/safety/staleness lint, `specs-review` PRD/RFC/ADR separation, living `THREAT_MODEL.md` with commit stamp & pointer tests) | `cli-anything` + Generated Skills | `codegen` (`skill-lint`) + `gate` (`skill-budget`) + `xtask` (`docs-check`) | `SKL001–SKL010` skill linter (`R0`, implemented); `SKL011–SKL012` safety/density checks, `CLAUDE.md` symlink check, `THREAT_MODEL.md` pointer verification (`R4`/`R5`). |
