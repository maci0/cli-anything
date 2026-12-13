---
name: cli-anything
description: Compile authorized web/mobile/desktop captures or API specs into clig + clispec v0.3 wire-faithful Rust CLIs and minimal-word agent skills, with offline replay, chaos, diff, drift, shadow, conformance scoring, and skill eval.
---

# cli-anything

Auto-JSON when piped; `-o toon` for lists; JSON errors on stderr last line.
Exact flags: `cli-anything schema [cmd]` (offline, zero auth).

## Commands
| Command | Effects | Purpose |
| :--- | :--- | :--- |
| `inspect <path>` | read | Inventory HAR/OpenAPI/GraphQL/APK/IPA/ASAR/D-Bus |
| `synthesize <in>` | idemp | Scrub capture -> cassettes + IR |
| `capture pcap <f>` | idemp | Import PCAP (`capture cdp`, `capture proxy`) |
| `generate <ws>` | idemp | Emit Rust CLI, `SKILL.md`, tests |
| `refine <ws> [in]` | idemp | Fuse coverage or `--agent <cmd>` |
| `replay <ws>` | read | Replay parity or `--chaos` |
| `diff <a> <b>` | read | Byte/semantic wire diff |
| `drift <ws>` | read | Classify upstream vs CLI drift |
| `shadow <ws>` | read | Read-only primary/candidate diff |
| `score <target>` | read | Score schema or `--binary` |
| `skill-lint <f>` | read | Check budget & `SKL001–SKL012` |
| `skill-eval <ws>` | read | Offline skill & replay eval |
| `gate <ws>` | read | Run all verification gates |
| `setup <dir>` | idemp | Install skill across clients |
| `plugins verify <ws>` | read | Verify plugin digests & WASM |
| `dist <ws>` | idemp | Emit release, Homebrew, SBOM |
| `registry build` | idemp | Build `registry.json` index |
| `selftest` | read | Catch planted mutations |
| `mcp` | read | Scoped MCP stdio server |

## Recipes
```sh
cli-anything synthesize session.har --name my-cli --out ./ws
cli-anything generate ./ws && cli-anything gate ./ws
cli-anything score --binary ./target/debug/cli-anything --strict
```

## Gotchas
- Default: `clean-room`; deep targets need `--policy authorized-deep`.
- Never pass secrets in argv. [references/workflows.md](references/workflows.md).
