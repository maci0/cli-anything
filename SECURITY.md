# Security & Responsible-Use Policy

## Authorized Scope
`cli-anything` is designed strictly for:
- Interoperability with applications, services, and devices you own or have explicit authorization to inspect.
- Building internal developer CLIs, API test suites, deterministic replay harnesses, and agent-friendly interfaces.
- Lawful research, education, and software preservation.

## Policy Modes
1. **`CleanRoom` (default)**: Operates on formal specifications (OpenAPI, GraphQL SDL, `.proto`), user-supplied HAR exports, documented public APIs, and publicly reachable HTML/JSON pages. Refuses binary/package inspection tools.
2. **`AuthorizedDeep` (explicit opt-in)**: Enables static inspection of authorized/owned JS bundles, debug Android APKs, debug iOS IPAs, Electron `.asar` archives, and desktop IPC interfaces, plus local dev-proxy capture with user-trusted dev certificates.

## Hard Refusal Boundaries (All Modes)
`cli-anything` intentionally does **not** implement or assist with:
- Solving, bypassing, relaying, or rendering CAPTCHAs, proof-of-work challenges, or WAF/anti-bot gates. Public fetches use a standard HTTP/1.1 client (`User-Agent: cli-anything/0.1`). If a site presents a human challenge, complete the site's official accessibility path yourself (for example hCaptcha Accessibility Pass or the site's built-in audio/a11y challenge), then import a normal browser HAR, set `<CLI>_COOKIE`, or pass `--cookie-jar` with a Netscape `cookies.txt` / session config you exported.
- Circumventing DRM, copy protection, paywalls, or license enforcement.
- Spoofing hardware/platform attestation (Apple App Attest, DeviceCheck, Google Play Integrity, SafetyNet).
- Injecting SSL-pinning bypasses or jailbreak/root-detection evasion into third-party binaries.
- Credential harvesting, session hijacking, or binary vulnerability exploitation.

## Secret & Cassette Hygiene
- All captured wire exchanges pass through the deterministic secret scrubber (`cli-anything-wire::redact`) before hitting disk.
- Generated CLIs NEVER accept secrets via CLI `argv` (enforcing `--token-stdin`, environment variables, or OS keyring with `chmod 600` fallback).
- Run `cargo xtask secrets` before committing cassettes or fixtures.
