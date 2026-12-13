# `cli-anything`

**Compile authorized websites, mobile apps (iOS/Android), desktop apps, and API specs into `clig` + `clispec` v0.3 wire-faithful Rust CLIs and minimal-token agent skills.**

Inspired by [`maci0/gauntlet`](https://github.com/maci0/gauntlet), [`morluto/rea`](https://github.com/morluto/rea), [`storytold/craft-anything`](https://github.com/storytold/craft-anything), [`erkamyaman/rust-anything`](https://github.com/erkamyaman/rust-anything), [`HKUDS/CLI-Anything`](https://github.com/HKUDS/CLI-Anything), and [`clispec.dev`](https://clispec.dev/).

---

## Why `cli-anything`?

AI agents are fast and reliable on well-designed CLIs, and slow/fragile on GUI clicking or ad-hoc wrapper scripts. `cli-anything` bridges that gap with:

- **Determinism-First Pure-Rust Core**: Every core stage—parsing, protocol framing, route/schema/auth synthesis, AST/package extraction, codegen, `SKILL.md` compilation, replay, wire diffing, scoring, `skill-lint`, drift detection, checkpointing, locking, and verification gates—runs 100% deterministically in pure Rust with zero LLM tokens and zero network access. Optional coding-agent refinement is strictly bounded behind deterministic verification gates.
- **Evidence-backed discovery** (`L0–L1`): Ingests HAR 1.2 captures, OpenAPI 3.x, GraphQL SDL, JS/TS bundles, and (in `authorized-deep` mode) debug mobile/desktop artifacts into content-addressed `EvidenceRecord`s with explicit `ResidualUnknown`s.
- **100% verifiable wire compatibility** (`cli-anything-wire`): Preserves HTTP version, exact raw query encoding, ordered/duplicate headers, encodings, and payloads; scrubs secrets, URL userinfo, and control-char-smuggled tokens before disk; verifies byte & semantic wire parity against an offline replay server with double-run wildcards, normalizers, drift detection, and planted-fault mutation `selftest`ing.
- **Native Rust CLIs following `clig.dev` + `clispec` v0.3 + `maci0/gauntlet` standards** (`cli-anything-codegen`): Generates standalone `clap` 4 binaries with `-o auto|text|json|ndjson|yaml|toon`, offline zero-auth `<cli> schema [subpath]`, flat commands, `effects`/`cardinality`/`output_kind`, `--dry-run`, `--yes` non-TTY & `NO_TUI` safety, `--idempotency-key`, `--fields`, `--read-only`, bounded NDJSON, zero ambient telemetry, `usage.kdl`, `opencli.json`, and `<cli> mcp-serve`.
- **Ultra-terse Agent Skills (`<= 200` words)** (`skill-lint`): Generates minimal-word `SKILL.md` files with progressive disclosure (`<cli> schema <cmd>` + `references/`) and lints word/token budgets, safety, and command accuracy automatically.

---

## Architecture (Strict L0–L5 Layering)

```text
crates/
  cli-anything-evidence  L0  Content-addressed evidence ledger, unknowns, result budgets, ToolError
  cli-anything-ir        L0  WireExchange IR, TargetSpec IR, clispec v0.3 schema + validator, usage/OpenCLI
  cli-anything-wire      L1  HAR/cassette ingestion, pre-disk secret scrubber, normalizers, wire diff, replay server, drift, selftest
  cli-anything-inspect   L1  Target router, HAR/OpenAPI/GraphQL/JS/Mobile/Desktop analyzers, auth flow inference
  cli-anything-codegen   L2  Rust clap 4 CLI compiler, minimal-word SKILL.md compiler, skill-lint
  cli-anything-engine    L3  Unified ToolSpec registry, CleanRoom/AuthorizedDeep policy, obligations/rules, gates
  cli-anything-mcp       L4  Scoped JSON-RPC 2.0 MCP stdio server (CLI_ANYTHING_MCP_FAMILIES)
apps/
  cli-anything           L5  Dogfooded clig + clispec v0.3 CLI binary
xtask/                   Gov Workspace checks: layers, schemas, secrets, ci
```

---

## Quick Start

```bash
# Build and verify the entire workspace + governance checks
cargo xtask ci

# Introspect cli-anything's own clispec v0.3 schema (offline, zero auth)
cargo run -p cli-anything -- schema

# Synthesize a TargetSpec IR + redacted cassettes from the sample HAR fixture
cargo run -p cli-anything -- synthesize fixtures/sample-todo.har --name todo-cli --out /tmp/todo-ws

# Generate a standalone Rust CLI + minimal SKILL.md + usage.kdl + tests
cargo run -p cli-anything -- generate /tmp/todo-ws

# Run the multi-gate verification suite (wire diff, clispec conformance, skill-lint, selftest)
cargo run -p cli-anything -- gate /tmp/todo-ws

# Lint any SKILL.md for minimal-word token economy
cargo run -p cli-anything -- skill-lint skills/cli-anything/SKILL.md

# Run mutation selftest proving the verification gates catch planted faults
cargo run -p cli-anything -- selftest

# Start scoped MCP stdio server
cargo run -p cli-anything -- mcp --families inspect,verify
```

---

## Documentation

| Document | Purpose |
| :--- | :--- |
| [Architecture](docs/ARCHITECTURE.md) | Layered crate DAG, Determinism-First boundary, Wire IR, Auth Graph, workspace layout, security model |
| [Gauntlet Standards](docs/research/GAUNTLET-STANDARDS.md) | Synthesis of all `maci0/gauntlet` standards, 71 review prompts, and `cli-anything` enforcement mapping |
| [Ecosystem Analysis](docs/research/ECOSYSTEM-ANALYSIS.md) | Deep research synthesis of REA, Craft Anything, Rust Anything, CLI-Anything, `clig`, `clispec` v0.3 |
| [Brainstorm: What You're Missing](docs/BRAINSTORM-WHAT-YOU-ARE-MISSING.md) | Blind spots, 7 wire-fidelity traps, mobile API shortcut, Gauntlet CLI hardening, agent guardrails |
| [Roadmap](docs/ROADMAP.md) | Phased milestones R0–R6 with explicit completion status |
| [PRD-00 Master](docs/prd/PRD-00-MASTER.md) | Vision, Determinism-First Mandate, personas, responsible-use boundaries, privacy, KPIs |
| [PRD-01 Ingestion & Discovery](docs/prd/PRD-01-TARGET-INGESTION-AND-DISCOVERY.md) | Deterministic Web/Android/iOS/Desktop discovery, guarded untrusted reads, Evidence Ledger, Auth state machines |
| [PRD-02 Wire Fidelity & Replay](docs/prd/PRD-02-WIRE-FIDELITY-REPLAY-AND-TESTING.md) | L4–L7 fidelity, control-char-safe scrubbing, DST seams, checkpoints/locks, replay/chaos, drift, planted-fault `selftest` |
| [PRD-03 CLI Standards & Codegen](docs/prd/PRD-03-CLI-STANDARDS-AND-CODEGEN.md) | `clig` + `clispec` v0.3 + Gauntlet CLI contracts, bounded NDJSON, `usage`, OpenCLI, Rust `clap` compiler & scorer |
| [PRD-04 Agent Skills & Token Economy](docs/prd/PRD-04-AGENT-SKILLS-AND-TOKEN-ECONOMY.md) | `<= 200`-word `SKILL.md` grammar, `skill-lint` (`SKL001–SKL012`), progressive disclosure, skill evals |
| [PRD-05 Orchestration, Plugins & Registry](docs/prd/PRD-05-ORCHESTRATION-PLUGINS-AND-REGISTRY.md) | Deterministic core + bounded ACP refinement, 5 verification gates, WASM/MCP plugins, checksummed releases & SBOM |

---

## Responsible Use & Security Policy

`cli-anything` is built for **authorized interoperability, internal developer tooling, lawful research, and software you own or have permission to inspect**. See [SECURITY.md](SECURITY.md) for our Clean-Room vs Authorized-Deep policy and explicit non-goals (no CAPTCHA/anti-bot evasion, no DRM circumvention, no attestation spoofing, no credential harvesting).

## License

Dual-licensed under MIT or Apache-2.0.
