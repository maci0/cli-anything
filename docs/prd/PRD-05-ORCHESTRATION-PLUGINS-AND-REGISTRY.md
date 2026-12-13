# PRD-05: Agent Orchestration, Specialized Review Gates, Plugins & CLI Registry

| Field | Value |
| :--- | :--- |
| **Document ID** | `PRD-05` |
| **Parent** | [PRD-00 Master](PRD-00-MASTER.md) |
| **Primary Crates** | `cli-anything-engine` (L3), `cli-anything-mcp` (L4), `apps/cli-anything` (L5) |
| **Primary Inspirations** | `maci0/gauntlet` (71 specialized review prompts, worktree/lock/checkpoint orchestration, process-group containment, checksummed releases & CycloneDX 1.5 SBOM), `storytold/craft-anything` (ACP + WASM/MCP plugins + ToolSpec), `ItamarZand88/CLI-Anything-WEB` (specialized reviewers), `HKUDS/CLI-Anything` (`refine` + CLI-Hub) |

---

## 1. Objective

Enforce the **Determinism-First Mandate**—making the entire core `cli-anything` pipeline 100% deterministic pure Rust (zero LLM calls, zero API keys, zero network)—while offering **strictly gate-bounded optional coding-agent refinement** for complex protocol/ergonomics edge cases, gated by five deterministic Rust verifiers, extensible via sandboxed WASM/MCP plugins, and shipped with `maci0/gauntlet`-grade checksummed releases, reproducible builds, and supply-chain hygiene.

---

## 2. Determinism-First Core + Strictly Bounded Agent Refinement

Inspired by `maci0/gauntlet`, `craft-anything`, and `rust-anything`:
- **Zero-AI Deterministic Core (Mandatory)**: `init`, `inspect`, `capture`, `synthesize`, `generate`, `replay`, `diff`, `score`, `skill-lint`, `selftest`, `drift`, `obligations`, and `gate` MUST run 100% deterministically in pure Rust with **zero LLM tokens, zero API keys, and zero network accounts**.
- **Optional Gate-Bounded Agent Refinement (`cli-anything refine --agent <cmd>`)**:
  - Reserved strictly for non-standard domain quirks (proprietary RPC framing, multi-step stateful pagination quirks, domain-specific text-table ergonomics, complex persisted desktop formats).
  - Invokes the user's own unmodified local coding agent via **CLI or Agent Client Protocol (ACP)** (`claude`, `codex`, `gemini`, `copilot`, `opencode`, or any ACP agent)—never touching or proxying AI provider credentials.
  - **Containment & Crash Resilience (Gauntlet Standard)**:
    - Runs inside an isolated Git worktree protected by a cross-platform directory lock (`flock` + in-process realpath registry, `O_CLOEXEC`) and crash-resumable atomic JSONL checkpoints (`state/checkpoints/<run-id>.json`, `0o600`, `O_NOFOLLOW` reads).
    - Spawns each agent in its own OS process group with `10s` `WaitGrace`, bounded output capture (`Capped()`), staged `SIGINT` (1st graceful finish, 2nd terminate, 3rd force-kill) vs immediate `SIGTERM`, and absolute-only `PATH`.
    - **Bounded Turn Loop (`--rounds 3`)**: Supplies a compact `TASK.md` + `cli-anything brief` summary (never dumping raw megabyte traces), then immediately runs the deterministic `gate` suite.
    - **Anti-Cheating Invariant**: Agents are strictly forbidden from weakening, skipping, or redefining any verification gate, lint floor, or planted-fault test, or self-waiving entries in `obligations.toml`.

---

## 3. Five Specialized Deterministic Verification Gates (`cli-anything gate`)

Upgraded from prompt-only checklists into **100% deterministic pure-Rust verifiers**, with optional advisory review passes mapped to [`maci0/gauntlet`'s 71 specialized review prompts](../research/GAUNTLET-STANDARDS.md) (`--reviews cli,sec,privacy,skills,dst,idempotency,release,...`):

| Gate | Owner / Scope | Concrete Deterministic Pass Criteria |
| :--- | :--- | :--- |
| **1. `wire-fidelity`** | Target IR & Cassettes vs Generated HTTP/IPC Client | Every endpoint in `TargetSpec` maps to a command; zero hallucinated endpoints; zero dead client methods; offline replay matches 100% of cassette exchanges (method, target encoding, ordered headers, content-encoding, payload, stream frames); cassette SHA-256 digests intact; seeded double-run outputs match byte-for-byte. |
| **2. `clispec-conformance`** | `clig.dev` + `clispec` v0.3 + Gauntlet CLI Contract | `schema` validates against v0.3 JSON Schema + referential integrity rules (no `NaN`/`±Inf`, no integer defaults past `±2^53`, parser-valid duration defaults); golden contract snapshots match flags, commands, defaults, exit codes, and env vars; static AST `env-surface` audit finds `0` undocumented env reads; runtime probes pass `100/100` (TTY auto-JSON, explicit `-o text` ANSI-free when piped, pre-parse `jsonRequested` last-line `stderr` JSON envelope + `replaceExit` broken-pipe truthfulness, non-TTY `--yes` & `NO_TUI` refusal, `opaque` byte invariance, `build_mode` beside `version`, zero-auth offline `schema`). |
| **3. `skill-budget`** | `SKILL.md` Token Economy, Triggering & Safety | Passes `SKL001–SKL012`: frontmatter `<= 65` words with trigger vocabulary, body `<= 200` words / `<= 450` tokens, zero unknown commands, 100% of recipes execute cleanly against replay server, progressive-disclosure links valid, autonomous-safety and density/anti-slop checks clean. |
| **4. `output-ux`** | Live Output, Bounded NDJSON & Protocol Leak Guard | Executes every command against replay cassettes in `text`, `json`, `ndjson`, and `toon` modes; enforces `1 MiB` NDJSON partial-line cap (`ndjsonPendingMax`) and split-write invariance; fails on raw protocol framing leaks (`wrb.fr`, `)]}'`, HTML stack traces in JSON, unstripped ANSI in piped mode, raw control bytes), unbounded dumps without `truncated`/`next_cursor`, or `stderr` leaking onto `stdout`. |
| **5. `security-hygiene`** | Secret Safety, Privacy, Containment & Policy | `unsafe_code = "forbid"` passes; `cargo clippy -- -D warnings` clean; zero unredacted secrets, URL userinfo, `$HOME`, emails, or control-char-joined tokens in cassettes/code/tests/argv logs; zero secrets accepted via `argv`; `chmod 600`/keyring + `safefile` (`O_NOFOLLOW\|O_NONBLOCK\|O_CLOEXEC`) + cross-platform lockfile enforcement; zero ambient telemetry; `--read-only` hard rail verified; zero prohibited CAPTCHA/DRM/attestation/SSL-pinning bypass modules; direct-dep containment & license allowlist clean. |

Every gate writes structured JSON findings (`confidence`, `severity`, `locator`, `evidence`, `remediation`) to `reports/gate-report.json`.

---

## 4. Iterative Coverage Expansion (`cli-anything refine`)

Inspired by `HKUDS/CLI-Anything`'s `/refine` command and `rust-anything`'s `obligations` + `rules`:
1. Ingests a new HAR capture, updated OpenAPI/proto spec, or `--focus <resource>` directive.
2. Diffs newly observed endpoints/fields against existing `TargetSpec` and `obligations.toml`.
3. Reports exact coverage delta (new endpoints, new response fields, resolved `ResidualUnknown`s, breaking upstream changes).
4. Re-generates/patches ONLY affected modules while strictly preserving:
   - Existing public CLI flags/output fields (breaking changes require explicit `--allow-breaking` + major version bump),
   - All human corrections in `rules.jsonl`,
   - Existing passing replay cassettes and custom manual tests.

---

## 5. Plugin Architecture (WASM Components + External MCP Providers)

Adopted directly from `storytold/craft-anything`:

### 5.1 Sandboxed WASM Component Plugins (`--features wasm-plugins`)
- Defined via WIT (`wit/cli-anything-plugin.wit`, semver-checked at load time):
  - `cli-anything:plugin/protocol-decoder` — decode custom binary/RPC wire protocols (for example proprietary game/IoT/enterprise framing) into canonical JSON/WireBody.
  - `cli-anything:plugin/target-extractor` — extract routes/schemas from custom app frameworks or file formats.
  - `cli-anything:plugin/gate-check` — add organization-specific compliance or linting gates.
- **Zero-Trust Sandbox**: Pure computation only (no ambient filesystem, network, env, or clock imports); bounded per-call execution fuel and `256 MiB` memory cap.

### 5.2 External MCP Tool & Provider Plugins
Configured in `cli-anything.toml` (`[[plugins.mcp]]`) with explicit `consent = true` default:
- Local stdio servers (for example external `jadx`, `ghidra`, `mitmproxy`, or internal company API catalog MCPs) or remote Streamable HTTP MCP servers.
- External binaries managed via SHA-256 checksum pins (`engines/table.rs` pattern from `craft-anything`) — never silently downloading unverified binaries.
- Results automatically wrapped as `EvidenceRecord`s with `engine: plugin:<id>`.

---

## 6. Unified `ToolSpec` Engine & Scoped MCP Server

Every user-visible operation in `cli-anything` is registered ONCE as a typed `ToolSpec` in `cli-anything-engine` (L3):
- Automatically exposed as a subcommand of `apps/cli-anything` (L5),
- Automatically exposed as an MCP tool in `cli-anything-mcp` (L4),
- Automatically carries `family` (`inspect`, `capture`, `wire`, `codegen`, `verify`, `workspace`), `policy_tier` (`CleanRoom` | `AuthorizedDeep`), `effects` (`read_only` | `idempotent` | `non_idempotent`), and JSON Schema.
- `CLI_ANYTHING_MCP_FAMILIES=inspect,verify` (or `cli-anything mcp --families inspect,verify`) scopes advertised MCP schemas for small-context models.

---

## 7. Checksummed Releases, Supply-Chain Hygiene & CLI Registry

Adopted from `maci0/gauntlet`'s release, SBOM, and supply-chain verification contracts so both `cli-anything` and every generated CLI ship ready for audited human and agent installation:
1. **Checksummed Native Releases & Self-Update**: Optional `cargo-dist` / GitHub Actions release workflow building static binaries for `x86_64/aarch64` Linux (`musl`), macOS (`apple-darwin`), and Windows with baseline ISA pins, SHA-256 `checksums.txt`, and SLSA provenance. Any installer or self-updater MUST verify downloaded artifacts with constant-time SHA-256 against `checksums.txt` BEFORE executing or atomically replacing a binary, and validate `owner/repo` identifiers strictly.
2. **Release Tag & Changelog Guards**: Release workflows MUST refuse tags older than `releases/latest`, tags whose commit is not on `main`, or tags lacking a structured `CHANGELOG.md` section with bullets under an impact heading (`Added`/`Changed`/`Deprecated`/`Fixed`/`Security`; `Removed` forbidden under `Unreleased` until a major release).
3. **Reproducible Builds & Zero-Dependency SBOM**: Verify two builds from separate clean trees produce identical binaries; emit a CycloneDX 1.5 `sbom.json` from the actual linked build graph using stdlib/lockfile metadata alone (adding zero third-party supply-chain deps) with resolved SPDX licenses.
4. **CI & Dependency Hygiene (`xtask deps`)**:
   - Every direct dependency must be a published release, imported by non-test code (zero unused prod deps), confined to declared crate containment sites, and under an allowlisted SPDX license.
   - Pin every GitHub Action in `.github/workflows/*.yml` to a 40-char commit SHA; pin every fetched external tool (`npx`/`uvx`/`bunx`/`cargo install`) to an exact version with `--ignore-scripts` on npm/npx; configure Dependabot with grouped `minor`/`patch` updates and separate `major` PRs; run `cargo audit`/`cargo deny` on every dependency/workflow touch.
   - Execute documented backup/restore recipes twice in CI to verify restore idempotency, and verify `THREAT_MODEL.md` source pointers and `Last reviewed` stamps.
5. **Package Managers & Agent Skill Registry**: Auto-generated Homebrew formula, `mise`/aqua manifest, `cargo install`, optional checksummed binary-fetcher shim, standard `skills/<name>/SKILL.md` (`npx skills add`), Claude Code plugin marketplace manifest, and `cli-anything-hub` `registry.json` metadata (carrying `clispec` score badge and `SKILL.md` word/token count).
