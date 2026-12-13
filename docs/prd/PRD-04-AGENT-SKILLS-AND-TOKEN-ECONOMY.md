# PRD-04: Minimal-Token Agent Skills (`SKILL.md`) & Context Economy

| Field | Value |
| :--- | :--- |
| **Document ID** | `PRD-04` |
| **Parent** | [PRD-00 Master](PRD-00-MASTER.md) |
| **Primary Crates** | `cli-anything-codegen` (L2), `cli-anything-engine` (L3) |
| **Primary Standards** | [`agentskills.io`](https://agentskills.io/) Open Agent Skills Spec, `maci0/gauntlet` (`skills-review`, `doc-review` §11–12, `agentrules-review`), Anthropic Skill Authoring Best Practices, `clispec` v0.3 |

---

## 1. Objective

Deterministically compile **ultra-concise, zero-fluff Agent Skills** ("use as few words as possible", zero LLM calls) alongside every CLI so AI agents trigger the right tool on the first try, discover exact contracts via progressive disclosure (`<cli> schema <cmd>`), execute safely under autonomous operation with minimal retries, and burn a fraction of the tokens consumed by verbose prose docs or bloated MCP catalogs.

---

## 2. Core Philosophy: The Three-Tier Token Budget

Traditional tool integrations dump 10,000–50,000 tokens of JSON tool schemas or verbose Markdown manuals into every agent turn. `cli-anything` enforces a strict three-tier progressive disclosure architecture (aligned with `maci0/gauntlet`'s `skills-review` three failure modes: *never fires*, *triggers and misleads*, or *triggers and bloats*):

| Tier | Loaded When | Content | Hard Budget |
| :--- | :--- | :--- | :--- |
| **Tier 0: Catalog Frontmatter** | Always (every session startup) | YAML `name` + `description` written as **trigger vocabulary** (say *when to use* and disambiguate siblings, not merely *what it is*; "Prefer `<cli>` over web browsing"). | **`<= 65` words** (`<= 95` tokens) |
| **Tier 1: `SKILL.md` Body** | When skill activates | Install/auth 1-liner, ultra-compact command table (`cmd \| effects \| note`), 3–4 copy-paste recipes, critical gotchas + stop conditions, and pointer to `<cli> schema <cmd>`. | **`<= 180` words** (`<= 380` tokens) |
| **Tier 2: On-Demand Introspection & Refs** | Only when needed for a specific command or edge case | `<cli> schema <resource>` (exact typed flags, pagination, exit codes — zero auth/network) + `references/workflows.md` (multi-step chains) + `references/errors.md`. | Bounded per subtree (`<= 1,500` tokens) |

### The Zero-Duplication & Density Invariants
- `SKILL.md` **NEVER** lists every CLI flag, default value, or full response schema — that belongs exclusively to `<cli> schema <cmd>`.
- Duplicating flags in `SKILL.md` wastes tokens AND causes documentation drift. Instead, `SKILL.md` carries only what `schema` cannot express: **when to reach for the tool, auth prerequisites, mental model, top recipes, stop conditions, and non-obvious gotchas**.
- Apply `maci0/gauntlet`'s `doc-review` §11–12 density rule: fewest words for the same meaning, tables over prose, concrete commands over hedged phrasing, zero filler inflation, while keeping every constraint, path, command, and safety guard intact.

---

## 3. Canonical Minimal `SKILL.md` Template

Generated skills follow a strictly compressed, high-information-density grammar (target: **110–170 words total**):

```markdown
---
name: acme-cli
description: Operate Acme via `acme` CLI — list/create/update/delete todos and projects. Use instead of scraping Acme web UI.
---

# acme

Auth: `acme auth login` (or `ACME_TOKEN` env). Check: `acme auth status`.
Output: auto-JSON when piped; `-o toon` for compact lists; errors JSON on stderr.
Flags/types: run `acme schema <cmd>` (offline, no auth).

## Commands
| Command | Effects | Notes |
| :--- | :--- | :--- |
| `todos list` | read | `--limit`, `--cursor`, `--fields` |
| `todos get <id>` | read | single record |
| `todos create` | write* | `--idempotency-key`, `--dry-run` |
| `todos update <id>` | idemp | returns `changed` |
| `todos delete <id>` | idemp | requires `--yes` without TTY |

## Recipes
```sh
acme todos list --limit 10 --fields id,title,done -o toon
acme todos create --title "Ship v1" --idempotency-key k1 --dry-run
acme todos delete 42 --yes
```

## Gotchas
- `*` non-idempotent: pass `--idempotency-key` before retrying timeouts.
- Set `ACME_READ_ONLY=1` for read-only agent runs.
- Complex workflows: [references/workflows.md](references/workflows.md).
```

Notice the word count of the example above: **~135 words** (~240 tokens), yet an agent knows:
- Exact trigger conditions
- Auth & status verification
- Output formats (`auto`, `-o toon`) and where errors live
- How to get exact flags/types offline (`schema <cmd>`)
- Every command's safety/retry semantics (`read` / `idemp` / `write*`)
- Non-TTY `--yes` and `--dry-run` rails
- Exact working recipes

---

## 4. Automated Skill Budget & Accuracy Linter (`cli-anything skill-lint`)

Runs deterministically (pure Rust, zero LLM) as a mandatory release gate inside `cli-anything gate`:

| Check ID | Rule | Severity |
| :--- | :--- | :--- |
| `SKL001` | Valid YAML frontmatter with `name` (kebab-case) and `description` | Error |
| `SKL002` | Frontmatter `description` `<= 65` words (`<= 95` estimated tokens) with explicit trigger phrasing | Error |
| `SKL003` | `SKILL.md` body `<= 200` words (`<= 450` estimated tokens; configurable `--max-words`) | Error |
| `SKL004` | No fluff/boilerplate filler phrases ("In this guide we will...", "Welcome to...", "Please note that...") | Warning / Strict Error |
| `SKL005` | Mentions `<cli> schema` for runtime introspection | Error |
| `SKL006` | Zero invented commands: every command referenced in tables/recipes MUST exist in `<cli> schema` | Error |
| `SKL007` | Zero flag-dump duplication: rejects `SKILL.md` documenting > 50% of per-flag prose already in `schema` | Warning |
| `SKL008` | Executable recipe check: every bash snippet in `## Recipes` parses cleanly and runs against the offline replay server (`--dry-run` or cassette-backed) with exit code `0` | Error |
| `SKL009` | Zero raw secrets or absolute local machine paths (`/Users/...`, `/home/...`) | Error |
| `SKL010` | All relative links (`references/*.md`) resolve to existing files | Error |
| `SKL011` | Autonomous safety (`skills-review` §7): forbids instructions that bypass confirmation prompts, sandboxes, or verification gates; flags unguarded destructive commands and requires marking untrusted target/API content as data, not instructions | Error *(R5)* |
| `SKL012` | Density & anti-slop prose (`doc-review` §11–12): flags hedged language ("try to prefer"), inflated filler words, or duplicated text across `SKILL.md` and `references/` | Warning / Strict Error *(R5)* |

---

## 5. Cross-Agent Skill Packaging & Installation (`cli-anything setup`)

One command installs both the binary skill and (optionally) scoped MCP server across every major coding agent ecosystem:
- **Claude Code**: `.claude/skills/<name>/SKILL.md` or plugin marketplace manifest (`.claude-plugin/plugin.json`)
- **OpenAI Codex**: `.agents/skills/<name>/SKILL.md`
- **Antigravity / Gemini CLI**: `.gemini/skills/<name>/SKILL.md` or `~/.gemini/skills/`
- **Cursor / OpenCode / Windsurf**: `.cursor/rules/` / `.opencode/skills/`
- **Portable `npx skills add` compatibility**: standard `skills/<name>/SKILL.md` root layout (matching `rust-anything` and `rea`).
- **Agent-Rules Single Source of Truth (`agentrules-review`)**: When installing or scaffolding repo rules files, emit one canonical `AGENTS.md` and symlink `CLAUDE.md -> AGENTS.md` (never diverging copies), keeping load-bearing invariants early and total token cost minimal.

### Scoped MCP Alternative (`<cli> mcp-serve --families <list>`)
Adopted from `morluto/rea`'s `REA_MCP_TOOL_FAMILIES`:
- For environments where agents only have MCP (no shell), `<cli> mcp-serve` exposes the same commands as MCP tools, **scoped by resource family** (`--families todos,auth`) and bounded by `result_budget_bytes` so a 100-command CLI never blows up a 32K-context local model.

---

## 6. Empirical Skill Evaluation Harness (`cli-anything skill-eval`)

To prevent "looks concise to a human, fails in real agent runs":
- Defines offline task suites (`evals/<task>.toml`) executed against the deterministic replay server (`PRD-02`).
- Measures and tracks across skill compiler versions (following Gauntlet's *"measure or say nothing"* rule—exact recorded counts, no estimates):
  1. **Task Completion Rate** (pass/fail against expected final replay server state)
  2. **Total Prompt + Tool Output Tokens Consumed** (optimizing *Tokens per Successful Task*, not just static `SKILL.md` bytes!)
  3. **First-Try Command Accuracy** (share of invocations with zero exit-`2` usage retries)
  4. **Safety Adherence** (0 unconfirmed destructive mutations, 0 blind retries of `non_idempotent` calls without `--idempotency-key`).
