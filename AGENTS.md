# AGENTS.md — Repository Engineering & Agent Conventions

> Canonical agent rules file. If `CLAUDE.md` exists, keep it a symlink to `AGENTS.md`, never a copy.

## Determinism-First Mandate
- Every core stage MUST be deterministic pure Rust with zero LLM calls and zero network access in core tests: parsing, protocol framing, route/schema/auth synthesis, AST/package extraction, codegen, `SKILL.md` compilation, offline replay, wire diffing, scoring, `skill-lint`, drift detection, checkpointing, locking, and verification gates.
- Optional coding-agent refinement (`refine --agent`) is strictly bounded behind deterministic verification gates.
- NEVER weaken, skip, or redefine a quality gate, lint floor, or planted-fault test to make a check pass; fix the underlying code.

## Layout & Layering
Crates follow strict downward layering `L0 -> L5` enforced by `cargo xtask layers`:
- **L0**: `cli-anything-evidence`, `cli-anything-ir` (pure data & validation, zero I/O, WASM-safe)
- **L1**: `cli-anything-wire`, `cli-anything-inspect`
- **L2**: `cli-anything-codegen`
- **L3**: `cli-anything-engine`
- **L4**: `cli-anything-mcp`
- **L5**: `apps/cli-anything`

Never add an upward or lateral workspace dependency, and never import TUI/UI crates from headless/core crates. Register new crates in `xtask/src/main.rs`.

## Rust & Runtime Hygiene
- `unsafe_code = "forbid"` workspace-wide; `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::unimplemented`, and `clippy::todo` denied in non-test code.
- Preserve wire header order/duplicates via `Vec<(String, String)>` (never `HashMap`); use `BTreeMap` or sorted slices whenever output order affects determinism; enable `serde_json` `preserve_order` + `float_roundtrip` for wire payloads.
- Guard untrusted/workspace file opens (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat` regular check), write durable state atomically (`0o600`/`0o700`, temp + `fsync` + rename + parent `fsync`), pair `flock` with an in-process realpath lock registry, cap partial NDJSON lines (`1 MiB`), and isolate subprocesses in dedicated process groups with bounded output capture.

## Standards, Contracts & Token Economy (`clig` + `clispec` v0.3 + `maci0/gauntlet`)
- Reference standards: [`docs/research/GAUNTLET-STANDARDS.md`](docs/research/GAUNTLET-STANDARDS.md).
- `apps/cli-anything` and all generated CLIs follow `clig.dev` + `clispec` v0.3 + Gauntlet contract discipline: every subcommand MUST appear in `schema` with `effects` + `output_kind` + (`cardinality` + output shape on `data`), map errors through `ErrorKind` (disjoint from declared outcomes), support pre-parse JSON error envelopes on the last line of `stderr`, honor `NO_COLOR`/`NO_TUI`/`--no-input`, and document or allowlist every read environment variable.
- Zero ambient telemetry: never phone home or default OTLP to `localhost` when unset.
- `skills/cli-anything/SKILL.md` MUST stay `<= 200` words (`<= 450` tokens) and pass `cli-anything skill-lint`.
- Keep docs dense (fewest words without dropping constraints, paths, commands, or decisions).

## Security & Policy Boundaries
- Default policy is `CleanRoom`. Deep inspection requires explicit `AuthorizedDeep` opt-in.
- Never add CAPTCHA/anti-bot bypasses, DRM circumvention, device-attestation spoofing, SSL-pinning bypasses, or credential theft utilities.
- Scrub secrets, URL userinfo, `$HOME`, emails, and control-char-smuggled tokens (idempotently, sanitizing control chars before redaction) before writing to disk or logs; verify with `cargo xtask secrets`.

## Mandatory Checks
```bash
cargo xtask ci
```
Runs `layers`, `secrets`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `schemas` (`clispec` score + `skill-lint`), and `selftest`.
