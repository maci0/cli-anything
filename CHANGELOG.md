# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Living threat model (`docs/THREAT_MODEL.md`) and CLI contract reference (`docs/CLI.md`).
- Environment variable template (`.env.example`) covering the complete `ENV_SURFACE_ALLOWLIST`.
- Supply-chain and documentation governance gates (`cargo xtask deps` and `cargo xtask docs-check`) wired into `cargo xtask ci`.
- Grouped Dependabot configuration (`.github/dependabot.yml`) and SHA-pinned tag release workflow (`.github/workflows/release.yml`).

### Changed
- Extended `ENV_SURFACE_ALLOWLIST` with `NO_TUI`, `NO_MOTION`, and `REDUCED_MOTION`.

### Fixed
- Automated verification of `CLAUDE.md` -> `AGENTS.md` symlink integrity, `THREAT_MODEL.md` file pointers, and `CHANGELOG.md` structure.

### Security
- Enforced 40-character commit-SHA pinning across all `.github/workflows/*.yml` actions.
- Enforced SPDX license allowlist and zero unreferenced `[workspace.dependencies]` checks in `cargo xtask deps`.

## [0.1.0] - 2026-12-13

### Added
- Initial Rust workspace (`L0`–`L5` layered architecture) implementing deterministic HAR/spec synthesis, codegen, `clispec` v0.3 schema/scoring, offline replay verification, symbolic regression, bounded refinement, MCP stdio server, and CycloneDX 1.5 SBOM generation.
