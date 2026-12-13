---
name: cli-anything
description: Compile authorized web/mobile/desktop captures or API specs into clig + clispec v0.3 wire-faithful Rust CLIs and minimal-word agent skills, with offline replay, diff, conformance scoring, and skill linting.
---

# cli-anything

Output: auto-JSON when piped; `-o toon` for compact lists; JSON errors on last line of stderr.
Exact flags/types: run `cli-anything schema [cmd]` (offline, zero auth).

## Commands
| Command | Effects | Purpose |
| :--- | :--- | :--- |
| `inspect <path>` | read | Inventory target (HAR/OpenAPI/GraphQL/JS/pkg) |
| `synthesize <input>` | idemp | Scrub capture -> cassettes + TargetSpec IR |
| `generate <ws>` | idemp | Emit Rust CLI + `SKILL.md` + `usage.kdl` + tests |
| `replay <ws>` | read | Verify wire parity against local replay server |
| `diff <exp> <act>` | read | Byte/semantic wire diff (exit 1 = diff found) |
| `score <schema>` | read | Validate `clispec` v0.3 schema (0–100) |
| `skill-lint <file>` | read | Enforce word/token budget & command accuracy |
| `gate <ws>` | read | Run all verification gates |
| `selftest` | read | Prove gates catch planted mutations |
| `mcp` | read | Scoped MCP stdio (`--families inspect,verify`) |

## Recipes
```sh
cli-anything synthesize session.har --name my-cli --out ./ws
cli-anything generate ./ws && cli-anything gate ./ws
cli-anything skill-lint ./ws/generated/skills/my-cli/SKILL.md
```

## Gotchas
- Default policy is `clean-room`; deep package inspection requires `--policy authorized-deep`.
- Never pass secrets in argv. Workflows: [references/workflows.md](references/workflows.md).
