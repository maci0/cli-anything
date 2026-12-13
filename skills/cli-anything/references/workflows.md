# `cli-anything` Workflows Reference

Loaded on demand when executing multi-step synthesis, wire debugging, or CI integration.

## 1. HAR Capture -> Verified Rust CLI
1. Export an authorized HAR 1.2 recording from browser DevTools or local dev proxy.
2. Run `cli-anything synthesize capture.har --name <cli> --out <workspace>` — secrets are deterministically redacted before cassettes write to disk, and `specs/target-ir.json` + `specs/clispec.v0.3.json` are generated.
3. Inspect `evidence/ledger.jsonl` and `obligations.toml` for any `ResidualUnknown`s.
4. Run `cli-anything generate <workspace>` to emit the standalone Rust crate, `usage.kdl`, `opencli.json`, and minimal `SKILL.md`.
5. Run `cli-anything gate <workspace>` to verify wire fidelity, `clispec` v0.3 conformance, and `SKILL.md` budget.

## 2. Debugging Wire Mismatches
- Run `cli-anything diff expected.cassette.jsonl actual.cassette.jsonl` (exits `1` as a declared `diff_found` outcome when mismatches occur).
- Pass `--normalize timestamps,uuids,volatile-headers` or `--normalize key-order` to separate benign nondeterminism from wire regressions.
- Record persistent human decisions in `rules.jsonl` so future `generate`/`refine` runs preserve them.

## 3. Scoped MCP Server
For MCP-only agents with small context windows, scope advertised families:
```sh
CLI_ANYTHING_MCP_FAMILIES=inspect,verify cli-anything mcp
```
