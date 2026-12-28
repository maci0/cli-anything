# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `cli-anything-inspect`: recover listing details, photo URLs, RSC cards, OpenGraph/JSON-LD detail pages, and public JSON search APIs; infer listing `get` commands from observed listing URLs.
- `cli-anything-codegen`: generated CLIs send standard `User-Agent`/`Accept`/`Accept-Language`, parse the same listing envelopes, accept listing id or URL on detail `get`, emit linear `--plain` text, optionally render listing photos with `--images kitty` / `--kitty-images`, and accept user-supplied sessions via `<CLI>_COOKIE`, `<CLI>_COOKIE_JAR`, or `--cookie-jar` (Netscape `cookies.txt` or session config). Cookie values stay off argv. CAPTCHA relay, Kitty CAPTCHA rendering, and challenge bypass stay out of the CLI.
- `docs/WALKTHROUGH-SG-RENTALS.md`: per-site synthesize/generate/run steps, filters, details, photo URLs, `--plain`, Kitty listing photos, official accessibility options, and HAR/cookie-jar import for human-challenge sites.
- `cli-anything-inspect`: recover HTML form fields, CSRF hidden inputs, login pages, Swagger UI / well-known OpenAPI documents, SSR tables/definition lists/comments, and documented SSH/`git clone` remotes from public pages; fuse discovered OpenAPI with live-web synthesis, keep fused evidence IDs in the merged ledger, and use the fetch origin when a spec omits `servers`.
- `cli-anything-codegen`: generated CLIs send `User-Agent`/`Referer`, POST HTML password forms as `application/x-www-form-urlencoded`, keep session cookies across redirects, parse SSR HTML tables into JSON, treat query `array` params as repeated keys, remap reserved flags such as `--version` to `--param-version` in clispec/skill recipes, and classify Anubis-style challenge pages as `bot_challenge_required`.
- `fixtures/html-session/`: generic HTML form, login, Swagger UI, and OpenAPI fixtures covering session/CSRF discovery without site-specific cases.
- `cli-anything-inspect`: recover public SSR listing payloads from Next.js `__NEXT_DATA__` and schema.org `ItemList`/`CollectionPage` JSON-LD (including nested `pageProps` collections), seed `GET` page endpoints with observed query keys, and keep discovery alive when first-party JS bundles return bot challenges.
- `cli-anything-inspect`: infer HAR HTML listing schemas from the same SSR payloads; challenge-only HAR captures exit `RC=11` (`bot_challenge_required`).
- `cli-anything-codegen`: generated CLIs parse SSR HTML into JSON listing envelopes and map HTML 403/429 or challenge pages to `bot_challenge_required`.
- `fixtures/sg-rentals/`: scrubbed EdgeProp/ERA HTML+HAR fixtures and PropertyGuru/SRX challenge HAR captures.

### Changed
- Workspace dependencies updated to latest crates.io releases, including `oxc_*` 0.165.0, `flate2` 1.2.0, `lzma-rust2` 0.27.0, and `thiserror` 2.0.27. MSRV raised from 1.97 to 1.100 to match `oxc` 0.165 and `smallvec` 2.0.0.

### Fixed
- Filter image-CDN hosts (`pic3.*`) and opaque `/vN/<mixed-case-id>` document paths that inflated 99.co discovery with hundreds of non-API URLs.
- Skip `/_not-found/*` App Router placeholders during web endpoint normalization.

## [0.8.1] - 2026-12-26

### Added
- `cli-anything-inspect` (`mobile.rs`): added Android `resources.arsc` (`RES_TABLE_TYPE 0x0002`) `ResStringPool` extraction alongside `AndroidManifest.xml`, surfacing API base URLs and endpoints compiled into `res/values/strings.xml`.
- `cli-anything-inspect` (`desktop.rs`): added zlib-compressed (`0x78` magic) XAR `Payload` decompression to `inspect_macos_pkg_bytes`.
- `docs/COMPATIBILITY.md`: recorded 1,020-app real-world sweep (`900` F-Droid Android APKs: `851/900` PASS = `94.6%`, 39,260 endpoints, median `177.4 ms` synthesize / `8.1 ms` generate / `19.0 ms` gate; `120` top Homebrew Cask native desktop apps: `53/60` downloaded PASS = `88.3%`; 0 crashes/codegen/gate failures across `18.17 GB`).

## [0.8.0] - 2026-12-25

### Changed
- Multi-core `std::thread::scope` parallelism, L2 cache-tiling, SIMD Teddy prefiltering, string interning, and zero-copy serialization across all hot paths (full measurements and Callgrind floor proofs in `docs/PERFORMANCE.md`):
  - `wire_redact_scan`: **30.3× faster** vs `v0.5.0` (`4.998 ms → 0.165–0.168 ms`, **`595–606 MB/s`**, `25.84M Ir` = **-96.2% Ir**) via 12-literal `SlimAVX2<2>` Teddy prefilter replacing high-hit `w/W`/`r/R` scans, fused `scrub_privacy_text` home-prefix redaction, 256-byte `BYTE_CLASS` bitmask LUT, and 64-byte signed-`i8` `needs_control_strip`.
  - `inspect_native_elf` & Android APKs: **93.8× faster** vs `v0.5.0` (`71.798 ms → 0.766 ms` / **`1.31 GB/s`** at 1 MB, `92.38M Ir` = **-89.9% Ir**) via fused 64 KiB L2-hot tiled scanning, borrow-free `lzcnt` backward SWAR expansion, `memchr3` + Teddy marker fusion, multi-core `std::thread::scope` for binaries `>= 2 MiB`, plus parallel multi-DEX/multi-`.so` scanning and parallel DEFLATE decompression in `mobile.rs`.
  - `inspect_js_bundle`: **5.17× faster** vs `v0.5.0` (`30.287 ms → 5.85–6.00 ms`, **`33.3–34.2 MB/s`**, `582.4M Ir` = **-65.8% Ir**; raw `oxc_parser::Parser::parse` is now **62.2%** of all instructions) via thread-local warm `oxc_allocator::Allocator` reuse, `StrPool` string interning, `FxHashMap`/`FxHashSet`, zero-copy `TempField` finishing, and multi-core `std::thread::scope` bundle analysis with deterministic `FnId`/`StrId` rebasing.
  - `codegen_and_lint`: **-80.9% Callgrind instructions** vs `v0.5.0` (`402.76M Ir → 76.98M Ir`, `7.651 ms → 2.61–2.77 ms`) via single-pass `render_enriched_specs_from_target`, arena `String` buffers, and zero-copy `.rodata` `GENERATED_RUNTIME_RS` writes.
  - `cli-anything schema`: **-72.7% Callgrind instructions** (`4.25M Ir → 1.16M Ir`, user-space `main` `0.60M Ir` vs `0.44M Ir` `ld-linux` floor; `p50` `4.45 ms → 2.89 ms`) via zero-clap direct `render_clispec_json_pretty` fast path.

## [0.7.1] - 2026-12-25

### Security
- `install.sh`: fail-closed SHA-256 verification (strips `*` binary-mode prefix, validates 64-hex digest, `openssl dgst -sha256` fallback, never bypasses verification), same-filesystem `mktemp` staging with `chmod 0755` before atomic `mv -f`, strict `$TAG` validation, `--proto '=https' --tlsv1.2 --`, and clean POSIX `EXIT`/`INT`/`TERM` traps.
- `cli-anything update`: `create_new(true)` unique temp staging with fd-based `set_permissions` (`fchmod`), strict `fs::canonicalize` error propagation, `--max-redirs 5 --`, full SemVer 2.0.0 §11 pre-release identifier comparison, and rejection of empty `-`/`+` suffixes and `.` segments.
- `cli-anything-wire` (`redact.rs`, `har.rs`, `cdp_live.rs`): full ECMA-48 CSI escape stripping, RFC 3986 userinfo delimiter bounds, overlapping edit leak prevention, recursive scrubbing under sensitive JSON keys, URL userinfo scrubbing in `scrub_exchange`, quoted KV redaction, exact `allow_origins` boundary checks, and overflow-safe chunked HTTP decoding.
- `cli-anything-engine` (`gate.rs`, `safefile.rs`): validated `cases.json` `meta.file` as a single relative filename, replaced raw reads with bounded regular-file reads, skipped symlinks in directory walks, and switched `WorkspaceLock` to `File::try_lock()` with inode verification.
- `cli-anything-codegen` (`--record-har`): unique `create_new(true)` `0600` temp staging, symlink rejection, case-insensitive `multipart`/`form-urlencoded` redaction, and value-level secret scrubbing across request/response bodies.
- `cli-anything-mcp`: strict JSON-RPC 2.0 object/`"2.0"` validation, 16 MiB bounded stdin line reader, `detail` schema declaration on `doctor`/`selftest`, and strict numeric argument validation.

### Fixed
- `cli-anything-inspect`: raised default `max_bundle_bytes` from 4 MiB to 12 MiB (unlocking large SSR HTML pages such as `cnn.com` and `amazonvideo.com`), tracked post-redirect `%{url_effective}` origin/script resolution, enabled in-memory redirect cookies (`-b ""`), bounded per-fetch `curl --max-time` by remaining `--max-crawl-secs`, failed unconditionally on non-zero `curl` exits, fixed UTF-8 char-boundary panic in iOS `NSExceptionDomains` parsing, fixed `BindingVal::Lazy` lexical scoping/redeclaration/alias handling in `js_shapes.rs`, aligned Tauri marker sets across `desktop.rs`, and bounded Hermes overflow/storage slices.
- `cli-anything-codegen` & `cli-anything-ir`: emitted valid Rust `\xHH` escapes in `push_rust_str_body`, added `--record-har` to `RESERVED_GLOBAL_FLAGS` and `enrich_clispec_in_place`, fixed `--fields` parity on wide `Single`/`Bounded` commands, disambiguated secret param flags, fixed markdown fence-state inversion in `skill.rs`, escaped `\n`/`\r`/`\t`/control chars in `push_escaped_kdl`, and recursed into `field.items.fields` in `validate_output_field`.
- `cli-anything-wire` (`diff.rs`, `symbolic.rs`): fixed `strict_header_order` scoping per `diff_headers` call, `regex::NoExpand` in custom patterns, duplicate HTTP header handling, `fit_constant` overflow, `"-0"` formatting, and per-route `emitted_pairs`.
- `apps/cli-anything` & `xtask`: unified pre-parse error format precedence (`-o text` beats `--json`), UTF-8 char-width table formatting with truncation, YAML hex/octal/binary quoting, UTF-8-safe `parse_json_string`, and comment/string-aware brace counting in `xtask`.

## [0.7.0] - 2026-12-25

### Changed
- Release profile switched from `opt-level = "s"` to `opt-level = 3`, enabling AVX2 auto-vectorization and loop unrolling across all workspace crates; removed unused `oxc_ast_visit` dependency.
- Added zero-clap fast path for `cli-anything --version` / `-V` to reduce CLI startup latency.
- Major performance optimizations across every crate, driving all 7 core benchmarks to verified hardware, external-crate, or kernel I/O floors (full measurements and Callgrind profiles in `docs/PERFORMANCE.md`):
  - `wire_diff`: **33.0× faster** vs `v0.6.0` (`0.323 ms → 0.0098 ms`, **-95.5% Ir**, **103,000×** vs `v0.5.0`) via `memchr`-accelerated UUID/ISO-8601 byte validators, cached custom patterns, O(N) lockstep JSON object comparison, and zero-alloc `AsciiCi` header keys.
  - `wire_symbolic`: **116× faster** (`0.025 ms → 0.0002 ms`, `186M fields/s`) via stack-allocated regression/SHA-256 buffers and borrowed slice matching.
  - `wire_redact_scan`: **16.4× faster** (`3.809 ms → 0.232 ms`, `431 MB/s`, **-94.1% Ir**) via 4 runtime-AVX2 `memchr3` scans replacing all 11 regex passes, 32-byte SIMD-vectorizable `needs_control_strip`, and zero-copy control-strip evasion proof (`scan_for_unredacted_secrets` at `17.9 GB/s`).
  - `inspect_native_elf`: **9.60× faster** (`7.527 ms → 0.784 ms`, `1.28 GB/s`, **-89.1% Ir**, **91.6×** vs `v0.5.0`) via AVX2 `memchr` jump-scanning, branchless 8-byte SWAR bound expansion, 16-slot direct-mapped stack cache, and zero-copy DEX/Hermes string streaming (`desktop.rs`, `mobile.rs`).
  - `inspect_js_bundle`: **2.60× faster** (`17.331 ms → 6.676 ms`, `30.0 MB/s`, **-59.8% Ir**) via fused single-pass `js_ast` + `js_shapes` direct AST walking with lazy local bindings, pooled `VarMap`, and runtime-AVX2 `memchr`/`memmem` replacing `AhoCorasickKind::DFA` (raw `oxc_parser` is now 52.1% of total instructions).
  - `codegen_and_lint`: **-73.5% Callgrind instructions** (`4.664 ms → 3.369 ms`; user CPU `1.06 ms` < `2.47 ms` kernel I/O floor) via direct zero-overhead `render_clispec_json_pretty` and `render_opencli_json_pretty`, borrowed IR planning, reused binding buffers, and deduplicated `create_dir_all`.
  - `e2e_workspace_gate`: **-48.8% Callgrind instructions** (`57.395 ms → 43.435 ms`; user CPU `5.36 → 2.00 ms`, 95.6% kernel + 9 durable `fsync`s) via single-pass `FileCache` across all 5 gates and removal of 2 redundant `fsync` calls on ephemeral `.cli-anything.lock`.

## [0.6.0] - 2026-12-24

### Added
- `cli-anything update` (alias `upgrade`) self-updater matching `gauntlet`/`microagent` conventions: checks GitHub Releases (`--check`, `--force`, `--version <TAG>`, `--repo <OWNER/REPO>`), verifies SHA-256 against `checksums.txt`, and atomically replaces the running executable.
- Root `install.sh` POSIX installer with SHA-256 verification and `cargo install` fallback, linked directly from `README.md` Quick Start.

### Changed
- Performance optimizations across `wire`, `inspect`, `codegen`, and `engine` (documented in `docs/PERFORMANCE.md` with reproducible `perf_bench` harness and offline SVG/HTML dashboard):
  - `wire_diff` **3,080× faster** (`1,008.7 ms → 0.327 ms`) via `LazyLock` built-in regexes, per-call `CompiledNormalizer`, `Cow<str>`, `HashMap` header indexing, and zero-clone JSON equality.
  - `inspect_native_elf` **11.35× faster** (`71.8 ms → 6.32 ms`, **12.3×** at 10 MB / `164 MB/s`) via whole-buffer `regex::bytes::RegexSet` auth & Tauri marker prefilters, `b'/'` fast-path, and bounded `HashSet<&[u8]>` ASCII run deduplication (`desktop.rs`), plus `LazyLock<RegexSet>` DEX auth scanning in `mobile.rs`.
  - `inspect_js_bundle` **1.86× faster** (`30.3 ms → 16.3 ms`, **39×** at 1 KB) via single shared `oxc_parser` AST parse (`with_parsed_js_program`), zero-copy `js_shapes::new_function`, `.contains()` prechecks on rare bundle regexes, and `LazyLock` regexes + regex-only HTML/RSC hydration scanning.
  - `codegen_and_lint` **1.68× faster** (`7.65 ms → 4.57 ms`) and `e2e_workspace_gate` **1.27× faster** (`72.8 ms → 57.6 ms`) via single-pass HAR 1.2 parsing (eliminating `sanitize_har_json` double-parse), `LazyLock<RegexSet>` in `skill.rs`, `HashSet` command lookup, single `CliSpecDocument` serialization, and deduplicated `gate.rs` reads/checks.
  - `wire_redact_scan` **1.27× faster** (`5.00 ms → 3.94 ms`, **-34.2% Callgrind instructions**, **-84.6% `memcpy`**) via `LazyLock<RegexSet>` prefilters, single-pass `Cow<str>` control-char stripping, and collapsed fixed-point loop.

## [0.5.0] - 2026-12-22

### Added
- Generated CLIs now accept a global `--record-har <PATH>` flag (or `<CLI>_RECORD_HAR` environment variable) that records every HTTP request/response hop (including `auth login` and redirects) as a redacted, `0600`-permissioned HAR 1.2 archive (appending across invocations) for debugging and replay via `cli-anything replay` / `cli-anything synthesize`.
- Deterministic HTML `<link>` API/feed/OpenSearch/EditURI discovery (`rel="https://api.w.org/"`, `rel="service-desc"`, `type="application/json|rss+xml|atom+xml|rsd+xml|opensearchdescription+xml"`) and WordPress `/wp-json/` + `/wp-json/wp/v2/` REST route index parsing (`(?P<id>...)` -> `{id}`) in `web_frontend.rs`, unlocking WordPress and hypermedia sites (`docker.com` 84 eps, `techcrunch.com` 85 eps, `lobste.rs` 3 eps, `en.wikipedia.org` 4 eps).
- Deterministic multi-IdP OAuth detection (`Google`, `GitHub`, `Microsoft / Entra ID`, `Apple Sign In`, `Discord`) in `web_frontend.rs`, populating `TargetSpec.auth_alternatives` alongside primary auth flows.
- First-party server-rendered `<form method="POST" action="...">` endpoint preservation in `web_frontend.rs` (including `.html`/`.jsp`/`.php`/`.do`/`.aspx` actions such as `sskduesseldorf.de`).
- Living compatibility matrix in `docs/COMPATIBILITY.md` tracking supported formats, auth schemes, Tranco Top-1,000 sweep metrics, and verified targets.

### Fixed
- Generated CLIs did not follow redirects. They now follow up to 5, drop credentials when a redirect leaves the original origin, and refuse https to http downgrades.
- Generated CLIs did not accept gzip, so APIs that require it rejected them. They now request gzip and decode it (bounded to 256 MiB).
- Binary error bodies were printed as raw bytes; they are now summarized by size and content type.
- Generated CLIs with hundreds of commands overflowed the 8 MiB main-thread stack in debug builds; `main` now runs on a 64 MiB thread.
- Scripts listed in `<script type="importmap">` were not crawled.
- Inline `<script>` dynamic `import("...")` entrypoints (SvelteKit/Vite), Astro island `component-url`/`renderer-url` modules, and TanStack Start / React Router v7 inline hydration manifests (`/assets/*.js`) were not discovered.
- Third-party icon/consent/chat scripts (e.g. `kit.fontawesome.com`, `js.qualified.com`) and malformed JS-concatenation script URLs returning HTTP 403/429 aborted the entire web crawl with `bot_challenge_required`; cross-origin script 403/429 responses are now skipped while preserving first-party bot-challenge refusal.
- Anti-bot "Client Challenge" pages served with HTTP 200 were reported as "no endpoints" instead of `bot_challenge_required`.

## [0.4.0] - 2026-12-21

### Added
- Deterministic Google OAuth2 / Google Identity Services (`accounts.google.com/gsi/client`, `accounts.google.com/o/oauth2`, `oauth2.googleapis.com/token`, `com.googleusercontent.apps.*`) and Google API scope (`https://www.googleapis.com/auth/*`, `https://mail.google.com/`) extraction in `web_frontend.rs` and `mobile.rs`.
- Request-shape recovery from JS bundles (`js_shapes.rs`): query parameters, nested JSON body fields, multipart fields, constants, types, and MD5-hashed passwords, resolved across wrapper functions and bundles.
- `AuthFlow::PasswordLogin`: generated CLIs get `auth login --username <U> --password-stdin` (or `<CLI>_USERNAME`/`<CLI>_PASSWORD`, or a no-echo prompt that asks again when nothing was entered), store the session cookie or bearer token `0600`, persist rotated cookies, and send the session only to the origin that issued it.
- `ParamSpec.default` and param types `json`, `object`, `array`, `json_body`, `query_string`, `string[]`, `file`, `secret`, `secret_md5`, `const`.
- `synthesize --page`, `--exclude-path`, `--max-bundles`, and `--max-crawl-secs` for live web URLs. A crawl cut short by its budget adds the `unk_web_crawl_budget` unknown.

### Fixed
- Generated CLIs refused `https://` origins. They now use `rustls` with system CAs (`SSL_CERT_FILE` honored).
- Generated CLIs tried only the first resolved address, sent `POST` without `Content-Length` when the body was empty, sent `object`/`array` body fields as strings, and created the auth temp file before restricting its mode.
- Colliding web command names got numeric suffixes (`media-2`); they now include their path segments (`posts-like`, `comments-like`).
- Routes built from `${a?.id}` were truncated, and hardcoded UUIDs became one command each.
- Generated crates failed `clippy -D warnings` on current stable (`const_is_empty`).
- Filtered third-party identity and payment SDK hosts (`accounts.google.com`, `apis.google.com`, `appleid.cdn-apple.com`, `js.stripe.com`, `js.braintreegateway.com`) from first-party SPA bundle fetching in `web_frontend.rs`, eliminating false-positive `RC=11` bot-challenge aborts on Google Sign-In sites such as `kaggle.com`.

### Changed
- Updated `sha2` to 0.11.

## [0.3.0] - 2026-12-16

### Added
- Pure-Rust decompression for Zstd (`ruzstd`), streaming BCJ-capable XZ (`lzma-rust2`), and Bzip2 (`bzip2-rs`) across `.deb` (`data.tar.zst`/`.xz`/`.bz2`), `.rpm`, `.tar.xz`/`.txz`, `.tar.zst`/`.tzst`, `.tar.bz2`/`.tbz2`, standalone `.bz2`/`.xz`/`.zst` binaries, and embedded SquashFS/DMG/Tauri compressed streams.
- RPM v4.12+ stripped CPIO (`07070X`) support via main-header file table resolution (`RPMTAG_BASENAMES`, `RPMTAG_DIRNAMES`, `RPMTAG_DIRINDEXES`, `RPMTAG_FILESIZES`/`RPMTAG_LONGFILESIZES`, `RPMTAG_FILEMODES`).
- Pure-Rust macOS `.pkg` installer inspection and synthesis (`xar!` XAR header + zlib XML TOC + Apple `pbzx` chunked XZ / gzip / xz / bzip2 / zstd + POSIX `odc` `070707` and SVR4 `newc` CPIO `Payload` scanning).
- Bounded web-asset and SDK source scanning inside compressed/raw tarballs (`.tar.gz`/`.tgz`/`.crate` Rust crates, `.gem` RubyGems with nested `data.tar.gz`), script-bundle zip scanning for `.vsix` (VS Code extensions), `.whl` (Python wheels), and `.nupkg` (NuGet/Squirrel) packages, and bounded nested `.jar` scanning for Spring Boot, WAR, and Eclipse OSGi `.zip` archives.
- HTML5 `<base href="...">` script/modulepreload URL resolution (Angular/PeerTube/subpath SPAs), ATProto `/xrpc/` endpoint extraction in `web_frontend.rs`, and `fuzz_compressed_zstd_xz_bz2_streams` coverage in `fuzz_corpus.rs`.

### Fixed
- Fixed `SKL006`/`SKL013` self-named command detection and numeric API version segment matching in `skill.rs`, `LINT002` wide-record `--fields` emission in `export.rs`, DMG embedded framework plist filtering (`com.apple.*`, `org.python.*`, `org.sparkle-project.*`, etc.), and third-party/license/doc/root-CA host deprioritization in `select_native_base_url`.

## [0.2.0] - 2026-12-14

### Added
- Pure-Rust parsers for YAML 1.2 (OpenAPI 3.0/3.1 & Swagger 2.0, including multi-line plain/quoted scalars), AsyncAPI 2.x/3.0, WSDL 1.1/2.0 SOAP XML, gRPC `.proto` (`google.api.http`), GraphQL Introspection JSON, and Postman Collection v2.1.
- Package and runtime extractors for `.deb`, `.rpm`, `.AppImage`, `.dmg`, `.tar.gz`/`.tgz`, generic `.zip`, unpacked `.app` directories, JVM `.jar`/`.war`, PyInstaller CArchive, Tauri v1/v2 IPC (`#[tauri::command]`), Flutter/Hermes/Xamarin `XABA`/Rust JNI/Kotlin-Native Mach-O UTF-16LE, WebSocket/SSE, and HTMX/HTML forms.
- Multi-auth (`TargetSpec.auth_alternatives`) extraction, runtime fallback, `auth status` reporting, and full `--dry-run` redaction across primary and alternative schemes (`BasicAuth`, `MutualTls`, `HmacSigning`/SigV4, OAuth2/OIDC, API key).
- Deterministic `SplitMix64` mutation fuzz harness (`crates/cli-anything-inspect/tests/fuzz_corpus.rs`) covering all untrusted parsers.
- Living threat model (`docs/THREAT_MODEL.md`), CLI contract reference (`docs/CLI.md`), `.env.example`, `cargo xtask deps`, `cargo xtask docs-check`, `.github/dependabot.yml`, and SHA-pinned `.github/workflows/release.yml`.

### Changed
- Extended `ENV_SURFACE_ALLOWLIST` with `NO_TUI`, `NO_MOTION`, and `REDUCED_MOTION`; added `cli-anything version` with `build_mode`, pre-parse `--json` intent, `1 MiB` NDJSON line cap, `--idempotency-key` on `non_idempotent` commands, `SPEC039`–`SPEC041`, and `SKL011`–`SKL013`.
- Bounded speculative web SPA crawl budgets and pre-fetch URL deduplication in `web_frontend.rs`.

### Fixed
- Eliminated `synthesize` vs `generate` `specs/clispec.v0.3.json` drift via shared canonical `enrich_clispec`.
- Fixed CWE-835 infinite-loop DoS in YAML `FlowCursor` caught by `fuzz_corpus`, HAR 1.2 `-1` aborted status handling, and Go/Rust `.rodata` bleed trimming.

### Security
- Added zero-`unsafe` `safefile` (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat` `S_IFREG`) and `WorkspaceLock` (`EX_TEMPFAIL` = 75) wired across workspace persistence, codegen, `inspect_path`, plugins, replay, and gate verification.
- Added control-character join-bypass redaction, `redact_argv`, and live stderr `scrub_privacy_text` (`$HOME` → `~/`, email masking).
- Enforced 40-character commit-SHA pinning across all `.github/workflows/*.yml` actions and SPDX license / workspace dependency checks in `cargo xtask deps`.

## [0.1.0] - 2026-12-13

### Added
- Initial Rust workspace (`L0`–`L5` layered architecture) implementing deterministic HAR/spec synthesis, codegen, `clispec` v0.3 schema/scoring, offline replay verification, symbolic regression, bounded refinement, MCP stdio server, and CycloneDX 1.5 SBOM generation.
