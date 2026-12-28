# CLI Contract Reference (`cli-anything`)

`cli-anything` implements `clig.dev` + `clispec` v0.3 conventions. Run `cli-anything schema [subpath]` (offline, zero auth) for the machine-readable command catalog.

## Global Flags & Output Modes

| Flag | Default | Behavior |
|---|---|---|
| `-o, --output <FORMAT>` | `auto` | Output format: `auto`, `text`, `json`, `ndjson`, `yaml`, `toon`. Explicit `-o` always wins (including `-o text` when piped). |
| `--json` | `false` | Hidden alias for `--output json`. In `auto` mode, non-TTY stdout also defaults to `json`; interactive TTY defaults to `text`. |
| `-q, --quiet` | `false` | Suppress non-error diagnostics on `stderr`. |
| `--no-input` | `false` | Force non-interactive mode even on a TTY (fails with exit `7` if interactive input is required). |
| `--read-only` | `false` | Block any mutating command before execution (exits with `10` / `PolicyDenied`). |

## Generated CLI Output, Accessibility, and Listing Photos

Generated per-site CLIs add these global flags (declared in `--help` and `schema`):

| Flag | Default | Behavior |
|---|---|---|
| `--plain` | `false` | Force linear plain-text output: one `key: value` per line, no tables, no ANSI. Image URLs print as `image:` / `image_alt:`. Cannot combine with `--json` or structured `-o` formats. |
| `--no-color` | `false` | Same linear text layout as `--plain` when the resolved format is text. Also honored when `NO_COLOR` is set or `TERM=dumb`. |
| `--images <MODE>` | `off` | `off` or `kitty`. `kitty` fetches listing photo URLs and draws them with the Kitty graphics protocol (`ESC _ G … ST`, chunked base64 PNG or RGB). |
| `--kitty-images` | `false` | Alias for `--images kitty`. |
| `--cookie-jar <PATH>` | unset | Path to a Netscape `cookies.txt` or session config (`{"cookie":"..."}` or `{"headers":{"Cookie":"..."}}`). Cookie values stay off argv. Also honored via `<CLI>_COOKIE_JAR`. `<CLI>_COOKIE` still accepts a raw `Cookie` header value. |

`-o text` on a non-TTY, `--plain`, `--no-color`, and `NO_COLOR` never emit Kitty escapes unless `--images kitty` or `--kitty-images` is set. `--json` / `ndjson` / `yaml` / `toon` never emit Kitty escapes; photo URLs and alt text stay in the structured payload. Kitty rendering is for listing photos only; CAPTCHA images are never fetched or drawn.

See [WALKTHROUGH-SG-RENTALS.md](WALKTHROUGH-SG-RENTALS.md) for per-site synthesize/generate/run commands, official accessibility options, HAR import, and cookie-jar/session cookies.

### Structured Error Envelope
In structured output modes (`json`, `ndjson`, `yaml`, `toon`, or piped `auto`), failures — including pre-parse argument errors — emit a single-line JSON envelope on the last line of `stderr`:

```json
{"error":{"kind":"usage","message":"...","hint":"...","retryable":false,"exit_code":2}}
```

## `synthesize` From a Live Web URL

| Flag | Default | Behavior |
|---|---|---|
| `--page <PATH>` | entry URL only | Also analyze this same-origin page's scripts. Repeatable. |
| `--exclude-path <PREFIX>` | none | Leave out endpoints under this path prefix. Repeatable. |
| `--max-bundles <N>` | `48` | JS bundles to fetch (1-512). |
| `--max-crawl-secs <N>` | `30` | Time budget for pages and bundles (1-1800). |

If a budget ends the crawl early, the result has the unknown `unk_web_crawl_budget` and endpoints may be missing.

Public SSR HTML (`__NEXT_DATA__`, listing JSON-LD) is enough to synthesize a `GET` page command when first-party JS is challenged. Challenged first-party bundles add `unk_web_bundle_bot_challenge`. HTTP 403/429 entry pages and challenge-only HAR captures exit `RC=11`.

## Password Login in Generated CLIs

When a bundle posts a username and password to a login route, the generated CLI has:

```bash
<cli> auth login --username <user> --password-stdin < password-file
```

Without `--password-stdin` it reads `<CLI>_PASSWORD`, then prompts without echo. `--username` falls back to `<CLI>_USERNAME`, then a prompt. The session is stored `0600` under `$XDG_CONFIG_HOME/<cli>/` and sent only to the origin that issued it. `<CLI>_COOKIE` overrides it. TLS uses the system CAs; `SSL_CERT_FILE` replaces them.

## Exit Codes

| Code | Name / Kind | Retryable | Meaning |
|---:|---|---|---|
| `0` | `Success` | No | Command succeeded. |
| `1` | `OutcomeFailed` | No | Declared non-error outcome failure (check failed, drift/diff detected, or strict score below threshold). |
| `2` | `usage` | No | Invalid arguments, malformed input, or schema/validation failure. |
| `3` | `auth` | No | Authentication missing, expired, or rejected. |
| `4` | `not_found` | No | Target file, workspace, or resource not found. |
| `5` | `conflict` | No | State conflict or advisory lock contention. |
| `6` | `confirmation_required` | No | Destructive or mutating operation requires explicit confirmation. |
| `7` | `tty_required` | No | Interactive TTY required, but stdout/stdin is non-interactive or `--no-input` / `NO_TUI` is active. |
| `8` | `rate_limit` | Yes | Upstream rate limit exceeded. |
| `9` | `network` | Yes | Network transport or connectivity failure. |
| `10` | `policy_denied` | No | Blocked by `CleanRoom` policy, `--read-only`, hard refusal boundary, or WASM resource limit. |
| `11` | `bot_challenge_required` | No | Upstream CAPTCHA/anti-bot challenge encountered (hard refusal; never bypassed). |
| `12` | `attestation_unsupported` | No | Hardware/platform attestation required (hard refusal; never spoofed). |
| `13` | `internal` | No | Unexpected internal failure or unrecoverable error. |
| `75` | `EX_TEMPFAIL` | Yes | Transient temporary failure; caller may retry with backoff. |
| `130` | `SIGINT` | No | Process interrupted by `SIGINT` (Ctrl-C). |

## Environment Variables

Every production `env::var` / `env::var_os` read in `crates/` and `apps/` is audited against `ENV_SURFACE_ALLOWLIST` by `cargo xtask env-surface`.

| Variable | Default | Purpose |
|---|---|---|
| `CLI_ANYTHING_MCP_FAMILIES` | unset (all) | Comma-separated MCP tool families to advertise (e.g. `inspect,verify`). |
| `CLI_ANYTHING_TELEMETRY` | unset (`0`) | Strict opt-in telemetry switch (`1` enables local Prometheus/OTLP metrics; zero ambient network egress). |
| `CLI_ANYTHING_WORKSPACE` | unset | Workspace directory path passed to bounded `refine --agent` subprocesses. |
| `CLI_ANYTHING_TASK_MD` | unset | Path to the refinement task markdown file passed to `refine --agent` subprocesses. |
| `NO_COLOR` | unset | Standard [no-color.org](https://no-color.org/) switch; disables ANSI color output when set. |
| `NO_TUI` | unset | Disables interactive TUI/prompts and forces non-interactive behavior. |
| `NO_MOTION` | unset | Disables animated spinners/progress transitions in terminal output. |
| `REDUCED_MOTION` | unset | Accessibility signal equivalent to `NO_MOTION` for reduced terminal motion. |
| `CLICOLOR` | unset | Standard ANSI color preference (`0` disables color on TTYs). |
| `CLICOLOR_FORCE` | unset | Forces ANSI color output when set to a non-zero value unless overridden by `NO_COLOR`. |
| `TERM` | system | Terminal capability string (`dumb` disables ANSI styling). |
| `PATH` | system | Executable lookup path for external toolchain checks (`doctor`) and opt-in `refine --agent`. |
| `HOME` | system | User home directory fallback for config/cache paths (scrubbed before persisting artifacts). |
| `XDG_CONFIG_HOME` | `~/.config` | Base directory for user configuration and auth store fallback. |
| `XDG_CACHE_HOME` | `~/.cache` | Base directory for local caches. |
| `XDG_RUNTIME_DIR` | system | Per-user runtime directory for ephemeral sockets/locks. |
