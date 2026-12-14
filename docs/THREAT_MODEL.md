# Threat Model

Last reviewed: 2026-12-13

Living security model for `cli-anything`. Every code pointer below is verified on disk by `cargo xtask docs-check`.

## Assets & Security Objectives
- **Host filesystem & workspace integrity**: prevent symlink traversal, FIFO/device hangs, partial-write corruption, and cross-process state races.
- **Credential & PII confidentiality**: zero raw tokens, cookies, URL userinfo, PEM keys, or `$HOME` paths persisted to cassettes, evidence ledgers, generated code, or telemetry.
- **Policy & authorization boundaries**: enforce `CleanRoom` by default; block unauthorized binary inspection and hard-refusal capabilities across all modes.
- **Supply-chain & execution integrity**: deterministic builds, zero `unsafe` Rust (`unsafe_code = "forbid"`), bounded WASM plugin execution, and SHA-pinned CI/release workflows.

## Trust Boundaries & Mitigations

### 1. Untrusted Specs, Captures, Web Bundles & Binaries
- **Threat**: Malformed HAR, OpenAPI, GraphQL SDL, `.proto`, JS bundles, APKs/IPAs, or Electron `.asar` archives triggering memory corruption, panics, zip-bombs, or code execution.
- **Controls**:
  - Workspace-wide `unsafe_code = "forbid"` and denied `unwrap`/`expect`/`panic!` in non-test code.
  - Pure-Rust static parsing in `crates/cli-anything-inspect/src/lib.rs` with zero dynamic code evaluation.
  - Deterministic wire normalization and redaction before persistence in `crates/cli-anything-wire/src/redact.rs`.

### 2. Workspace Files & Subprocess Isolation
- **Threat**: TOCTOU symlink swaps, FIFO/socket blocking reads, torn JSONL writes, unbounded checkpoint growth, or runaway refinement agents.
- **Controls**:
  - `crates/cli-anything-engine/src/safefile.rs`: checks `symlink_metadata` to reject symlinks and non-regular files, writes durable state atomically (`0o600`/`0o700`, temp + `fsync` + rename), uses RAII advisory lockfiles, and caps JSONL checkpoints at `1 MiB`.
  - `crates/cli-anything-engine/src/refine.rs`: bounded refinement rounds with explicit `CLI_ANYTHING_WORKSPACE` / `CLI_ANYTHING_TASK_MD` environment handoff and Tier 1 gate verification.

### 3. Credentials, Redaction & Telemetry
- **Threat**: Secret leakage via CLI `argv` (visible in process listings), committed cassettes, control-character-smuggled headers, or ambient telemetry exfiltration.
- **Controls**:
  - `crates/cli-anything-wire/src/redact.rs`: deterministic session-scoped scrubbing applied before captured frames hit disk, preserving dataflow correlation via stable placeholders.
  - Generated CLIs never accept secrets via `argv` (enforcing `--token-stdin`, env vars, or OS keyring/`0o600` store); see `SECURITY.md` and `docs/CLI.md`.
  - `crates/cli-anything-engine/src/telemetry.rs`: strict opt-in (`CLI_ANYTHING_TELEMETRY=1`), zero ambient telemetry, zero network side effects, secret-scrubbed labels.
  - `xtask/src/main.rs` (`cargo xtask secrets` and `cargo xtask env-surface`): blocks committed JWTs, GitHub tokens, AWS keys, Stripe keys, PEM private keys, and undocumented `env::var` reads.

### 4. Policy Modes (`CleanRoom` vs `AuthorizedDeep`) & Hard Refusals
- **Threat**: Accidental or unauthorized deep binary/bundle inspection, or misuse for anti-bot bypass, DRM circumvention, attestation spoofing, or credential harvesting.
- **Controls**:
  - Default policy in `apps/cli-anything/src/main.rs` is `CleanRoom` (formal specs, user-supplied HARs, documented public APIs only; refuses binary/package inspection with `PolicyDenied`, exit `10`).
  - `AuthorizedDeep` requires explicit `--policy authorized-deep` opt-in for owned/authorized bundles and local dev-proxy captures.
  - Hard refusal boundaries documented in `SECURITY.md` apply in all modes (`BotChallengeRequired` exit `11`, `AttestationUnsupported` exit `12`).

### 5. WASM Plugin Sandbox
- **Threat**: Untrusted plugin exhausting CPU/memory or accessing host filesystem/network.
- **Controls**:
  - `crates/cli-anything-engine/src/wasm_host.rs`: enforces deterministic fuel budgets (`fuel_limit`, trapping with `PolicyDenied`) and linear memory caps (`max_memory_bytes`, default `256 MiB`) with no ambient host capabilities.

### 6. Supply Chain & CI/Release Governance
- **Threat**: Compromised GitHub Actions tags, unapproved dependency licenses, stale/unreferenced dependencies, or unverified release artifacts.
- **Controls**:
  - `xtask/src/main.rs`: enforces L0–L5 crate DAG (`layers`), 40-char SHA-pinned GitHub Actions, SPDX license allowlist, zero unreferenced `[workspace.dependencies]` (`deps`), CycloneDX 1.5 SBOM (`sbom`), and doc/contract parity (`docs-check`, `contracts`, `repro-check`, `schemas` including `skills/cli-anything/SKILL.md`).
