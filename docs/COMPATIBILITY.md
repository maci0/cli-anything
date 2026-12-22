# Compatibility Matrix (`cli-anything`)

Living status document tracking deterministic synthesis, codegen, and `gate` verification across real-world websites, mobile apps, desktop installers, ecosystem packages, and API specifications.

> **Safety & Policy Note**: `cli-anything` never bypasses CAPTCHAs, Cloudflare/WAF bot challenges, DRM, SSL pinning, or hardware attestation. Sites returning HTTP 403/429 or challenge HTML exit deterministically with `RC=11` (`bot_challenge_required`). Binary/package targets require `--policy authorized-deep` for user-owned, open-source, or authorized artifacts.

## 1. Supported Target Formats & Ecosystems

| Category | Formats / Inputs | Status | Notes |
|---|---|---|---|
| **Live Web SPAs & MPAs** | `https://...` (Next.js, Nuxt, SvelteKit, Astro, Remix, React Router v7, TanStack Start, Angular, Vue/Vite, HTMX, HTML POST forms, GraphQL, WebSocket/SSE, ATProto `/xrpc/`) | Supported | Honors `<base href>`, `<script type="importmap">`, inline `import()`, Astro islands, TanStack manifests; recovers JS request shapes (`js_shapes.rs`) and password login |
| **API Specifications** | OpenAPI 3.0/3.1 (JSON & YAML 1.2), Swagger 2.0, AsyncAPI 2.x/3.0, WSDL 1.1/2.0 SOAP XML, gRPC `.proto` (`google.api.http`), GraphQL SDL & Introspection JSON, Postman v2.1, HAR 1.2 | Supported | Pure-Rust parsers; 100% pass rate across 30+ enterprise specs (Stripe, GitHub, Kubernetes, OpenAI, DigitalOcean, CircleCI, Google APIs) |
| **Android & iOS Mobile** | `.apk` (Dalvik DEX, Flutter AOT, React Native Hermes, Xamarin `XABA`/LZ4, Rust/Go/C++ JNI `.so`), `.ipa` (Mach-O, `Info.plist`, binary plist, Flutter/RN) | Supported (`--policy authorized-deep`) | Extracts Google/OAuth2 scopes (`googleapis.com/auth/*`, `mail.google.com`), Retrofit/OkHttp/Ktor routes |
| **Desktop Installers & Binaries** | macOS `.dmg`, `.pkg` (XAR + `pbzx` + `odc` CPIO), `.app.zip`, `.app`; Linux `.deb` (`gz`/`xz`/`zst`/`bz2`), `.rpm` (`newc` & v4.12+ `07070X` stripped CPIO), `.AppImage`; Windows `.zip`/`.exe`/`.nupkg`; Electron `app.asar`; Tauri v1/v2; PyInstaller; standalone `.bz2`/`.xz`/`.zst` | Supported (`--policy authorized-deep`) | Pure-Rust decompression (`flate2`, `ruzstd`, `lzma-rust2`, `bzip2-rs`) with full BCJ filter support |
| **Ecosystem SDK Packages** | Python `.whl` (PyPI), npm `.tgz`, Rust `.crate` (crates.io), Ruby `.gem` (RubyGems), VS Code `.vsix`, JVM `.jar`/`.war` (incl. nested Spring Boot / OSGi JARs) | Supported (`--policy authorized-deep`) | Synthesizes API endpoints & auth schemes directly from published SDK packages |

## 2. Authentication Schemes Supported

| Scheme | Detection & Codegen | Notes |
|---|---|---|
| `OAuth2Pkce` (Multi-IdP) | Google (`accounts.google.com/gsi/client`, `/o/oauth2`, `googleapis.com/auth/*`), GitHub (`/login/oauth/authorize`), Microsoft/Entra ID (`login.microsoftonline.com`), Apple (`appleid.apple.com`), Discord (`discord.com/api/oauth2`), plus OpenAPI/mobile OAuth2 | Emitted as primary `auth` or in `auth_alternatives` |
| `PasswordLogin` | Detected from JS login request shapes (`js_shapes.rs`) | Generates `auth login --username <U> --password-stdin` with `0600` session storage and cookie rotation |
| `BrowserSession` | CSRF headers, `credentials: "include"`, `/login` / `/auth/` / POST form actions | `COOKIE` env var + `auth status` |
| `BearerToken` / `ApiKey` / `BasicAuth` / `MutualTls` / `HmacSigning` | OpenAPI multi-auth, JS bundles, mobile & native binaries | Runtime fallback across `auth_alternatives` and full `--dry-run` redaction |

## 3. Tranco Top-1,000 Websites Sweep (2026-12-22)

Automated sweep of the Tranco Top-1,000 domains (`synthesize` -> `generate` -> `gate`, `--max-crawl-secs 10 --max-bundles 8`, release binary):

| Metric | Count | Notes |
|---|---:|---|
| **PASS (`gate` 100/100)** | **347** | **100% of passing sites scored 100/100** (0 gate/codegen failures, 0 timeouts) |
| Bot-Challenge Refused (`RC=11`) | 117 | Cloudflare/WAF HTTP 403/429 or challenge HTML (refused per policy) |
| Static / No Frontend API (`RC=2`) | 185 | Static pages or non-API landing pages |
| Non-Web / Infra / Unreachable (`RC=9`) | 351 | DNS/CDN/telemetry/root-server apex domains without HTTPS web pages |
| **Reachable Non-Bot Pass Rate** | **347/532 (65.2%)** | Auth breakdown: `{'none': 158, 'browser_session': 114, 'bearer_token': 67, 'o_auth2_pkce': 8}` |

### Top Verified Tranco Websites (by Discovered Endpoints)

| Tranco Rank | Domain | Status | Endpoints | Primary Auth | OAuth Alternatives | Gate Score |
|---:|---|---|---:|---|---|---:|
| #692 | `fontawesome.com` | PASS | 227 | `bearer_token` | - | 100/100 |
| #948 | `pbs.org` | PASS | 225 | `browser_session` | - | 100/100 |
| #447 | `duolingo.com` | PASS | 223 | `bearer_token` | Google, Apple | 100/100 |
| #545 | `shein.com` | PASS | 137 | `browser_session` | - | 100/100 |
| #693 | `life360.com` | PASS | 73 | `bearer_token` | - | 100/100 |
| #936 | `pikabu.ru` | PASS | 70 | `browser_session` | - | 100/100 |
| #522 | `eventbrite.com` | PASS | 69 | `o_auth2_pkce` | Apple | 100/100 |
| #848 | `fiverr.com` | PASS | 58 | `browser_session` | - | 100/100 |
| #62 | `tiktok.com` | PASS | 55 | `browser_session` | - | 100/100 |
| #871 | `agoda.com` | PASS | 53 | `browser_session` | Google, Apple | 100/100 |
| #794 | `kleinanzeigen.de` | PASS | 49 | `none` | - | 100/100 |
| #909 | `paramountplus.com` | PASS | 43 | `bearer_token` | - | 100/100 |
| #498 | `goodreads.com` | PASS | 35 | `browser_session` | Apple | 100/100 |
| #897 | `ted.com` | PASS | 35 | `bearer_token` | - | 100/100 |
| #281 | `alidns.com` | PASS | 33 | `browser_session` | - | 100/100 |
| #976 | `faphouse.com` | PASS | 29 | `browser_session` | - | 100/100 |
| #318 | `tinyurl.com` | PASS | 28 | `browser_session` | - | 100/100 |
| #400 | `afternic.com` | PASS | 25 | `bearer_token` | Google | 100/100 |
| #766 | `beget.ru` | PASS | 25 | `bearer_token` | - | 100/100 |
| #759 | `lenovo.com` | PASS | 24 | `browser_session` | - | 100/100 |
| #809 | `wattpad.com` | PASS | 24 | `o_auth2_pkce` | - | 100/100 |
| #223 | `bbc.com` | PASS | 22 | `bearer_token` | - | 100/100 |
| #387 | `globo.com` | PASS | 22 | `browser_session` | - | 100/100 |
| #783 | `nintendo.com` | PASS | 21 | `bearer_token` | - | 100/100 |
| #127 | `samsung.com` | PASS | 20 | `bearer_token` | - | 100/100 |
| #979 | `elmundo.es` | PASS | 20 | `browser_session` | - | 100/100 |
| #430 | `go.com` | PASS | 19 | `none` | - | 100/100 |
| #83 | `roblox.com` | PASS | 18 | `browser_session` | - | 100/100 |
| #364 | `bilibili.com` | PASS | 18 | `browser_session` | - | 100/100 |
| #621 | `time.com` | PASS | 18 | `bearer_token` | - | 100/100 |
| #938 | `disqus.com` | PASS | 18 | `none` | - | 100/100 |
| #37 | `netflix.com` | PASS | 17 | `browser_session` | - | 100/100 |
| #162 | `tumblr.com` | PASS | 17 | `none` | - | 100/100 |
| #875 | `wyzecam.com` | PASS | 17 | `none` | - | 100/100 |
| #80 | `spotify.com` | PASS | 16 | `bearer_token` | - | 100/100 |

### Verified Multi-IdP OAuth Websites (Google / GitHub / Microsoft / Apple)

| Source | Domain | Status | Endpoints | Primary Auth | Detected OAuth Providers | Gate Score |
|---|---|---|---:|---|---|---:|
| Tranco #44 | `live.com` | PASS | 15 | `bearer_token` | Microsoft | 100/100 |
| Tranco #52 | `pinterest.com` | PASS | 4 | `o_auth2_pkce` | OAuth2/Google | 100/100 |
| Tranco #104 | `wordpress.com` | PASS | 3 | `browser_session` | Google | 100/100 |
| Tranco #115 | `msn.com` | PASS | 10 | `bearer_token` | Microsoft | 100/100 |
| Tranco #139 | `dropbox.com` | PASS | 2 | `o_auth2_pkce` | OAuth2/Google | 100/100 |
| Tranco #149 | `outlook.com` | PASS | 14 | `bearer_token` | Microsoft | 100/100 |
| Tranco #314 | `grammarly.com` | PASS | 2 | `o_auth2_pkce` | OAuth2/Google, Apple | 100/100 |
| Tranco #366 | `ok.ru` | PASS | 4 | `o_auth2_pkce` | OAuth2/Google, Apple | 100/100 |
| Tranco #400 | `afternic.com` | PASS | 25 | `bearer_token` | Google | 100/100 |
| Tranco #447 | `duolingo.com` | PASS | 223 | `bearer_token` | Google, Apple | 100/100 |
| Tranco #498 | `goodreads.com` | PASS | 35 | `browser_session` | Apple | 100/100 |
| Tranco #522 | `eventbrite.com` | PASS | 69 | `o_auth2_pkce` | OAuth2/Google, Apple | 100/100 |
| Tranco #524 | `wp.com` | PASS | 2 | `browser_session` | Google | 100/100 |
| Tranco #585 | `wired.com` | PASS | 4 | `bearer_token` | Google | 100/100 |
| Tranco #625 | `wix.com` | PASS | 4 | `browser_session` | Google | 100/100 |
| Tranco #689 | `uber.com` | PASS | 11 | `browser_session` | Google | 100/100 |
| Tranco #695 | `nbcnews.com` | PASS | 8 | `o_auth2_pkce` | OAuth2/Google, Apple | 100/100 |
| Tranco #698 | `xhamster.com` | PASS | 4 | `browser_session` | Google | 100/100 |
| Tranco #699 | `jotform.com` | PASS | 14 | `bearer_token` | Google, Apple | 100/100 |
| Tranco #743 | `pinimg.com` | PASS | 1 | `bearer_token` | Google | 100/100 |
| Wave 9 | `kaggle.com` | PASS | 14 | `bearer_token` | Google | 100/100 |
| Wave 10 | `semanticscholar.org` | PASS | 16 | `o_auth2_pkce` | Google | 100/100 |

## 4. Featured Websites, Mobile Apps, Desktop Installers & Specs

| Target | Category | Status | Endpoints | Auth | Gate / Build |
|---|---|---|---:|---|---|
| `www.jefit.com` | Live Web SPA | PASS | 173 | `browser_session` | 100/100 + compiled release CLI + `score --binary` 100/100 |
| `www.sskduesseldorf.de` | Live Web (Banking) | PASS | 8 (`--page`) | `browser_session` / `bearer_token` | 100/100 (homepage + `/de/home/login-online-banking.html`) |
| `railway.com` | Live Web (TanStack/Vite) | PASS | 13 | `bearer_token` | 100/100 (inline hydration manifest) |
| `modal.com` | Live Web (SvelteKit) | PASS | 13 | `none` | 100/100 (inline dynamic `import()`) |
| `framatube.org` | Live Web (Angular/PeerTube) | PASS | 23 | `bearer_token` | 100/100 + `cargo test` + `score --binary` 100/100 |
| `vercel.com` / `supabase.com` / `huggingface.co` | Live Web SPAs | PASS | 97 / 8 / 31 | `none` / `bearer_token` | 100/100 |
| `docker.com` / `techcrunch.com` | WordPress REST (`/wp-json/wp/v2/`) | PASS | 84 / 85 | `none` / `browser_session` | 100/100 |
| `en.wikipedia.org` / `lobste.rs` | HTML `<link>` (RSD/OpenSearch/RSS) | PASS | 4 / 3 | `none` | 100/100 |
| `Thunderbird` / `FairEmail` / `DAVx5` / `OuterTune` | Android APKs (Google OAuth) | PASS | 20 / 221 / 23 / 18 | `o_auth2_pkce` (Google scopes) | 100/100 |
| `Immich` / `Breezy Weather` / `Thunder` / `Obsidian` | Android APKs (Flutter/Native) | PASS | 43 / 111 / 96 / 37 | `o_auth2_pkce` / `api_key` / `bearer_token` | 100/100 (`breezy` `cargo check` clean) |
| `cloudflared.pkg` / `AWSCLIV2.pkg` / `gh.pkg` | macOS `.pkg` (XAR + `pbzx`) | PASS | 1 / 1 / 16 | `api_key` / `basic_auth` / `bearer_token` | 100/100 |
| `Syncthing.dmg` / `Zed.dmg` / `IINA.dmg` / `KeePassXC.dmg` | macOS `.dmg` | PASS | 9 / 4 / 5 / 4 | `api_key` / `none` | 100/100 (`Syncthing` `cargo check` clean) |
| `Ente` / `Draw.io` / `Bruno` (`.rpm` `07070X`) | Linux `.rpm` (Electron) | PASS | 302 / 222 / 188 | `bearer_token` | 100/100 |
| `RustDesk` / `LocalSend` / `Standard Notes` (`.deb`) | Linux `.deb` (`xz`/`zst`) | PASS | 29 / 15 / 266 | `bearer_token` / `none` | 100/100 |
| `Nextcloud.AppImage` / `Heroic.tar.xz` / `Inso.tar.xz` | Linux AppImage / `.tar.xz` | PASS | 28 / 186 / 256 | `none` / `bearer_token` / `api_key` | 100/100 |
| `DBeaver` (`.zip` OSGi) / `Nushell` (`.zip`) / `rclone` (`.zip`) | Windows/Linux `.zip` | PASS | 5 / 2 / 80 | `bearer_token` / `api_key` | 100/100 |
| `PyGithub` / `jira` / `openai` / `anthropic` / `stripe` (`.whl`) | PyPI Python Wheels | PASS | 256 / 50 / 55 / 83 / 129 | `bearer_token` / `api_key` | 100/100 (`jira` `cargo test` + `score --binary` 100/100) |
| `discord.js` / `@linear/sdk` / `@notionhq/client` (`.tgz`) | npm Tarballs | PASS | 128 / 4 / 2 | `bearer_token` | 100/100 (`discord.js` `cargo check` clean) |
| `octocrab` / `async-openai` / `slack-morphism` (`.crate`) | crates.io Rust Crates | PASS | 119 / 42 / 2 | `api_key` / `bearer_token` | 100/100 (`async-openai` `cargo test` + `score --binary` 100/100) |
| `octokit` / `stripe` / `twilio-ruby` (`.gem`) | RubyGems | PASS | 21 / 2 / 2 | `bearer_token` / `api_key` | 100/100 |
| `Cline` (`.vsix`) | VS Code Extension | PASS | 64 | `none` | 100/100 |
| Google Drive/Gmail/Calendar/YouTube/CircleCI/OpenAI/Stripe/K8s | OpenAPI 3.0/3.1 YAML/JSON | PASS | 3–1,163 | Multi-auth (`OAuth2Pkce`, `Bearer`, `ApiKey`, `Basic`) | 100/100 (`circleci` `cargo test` + `score --binary` 100/100) |
| GitHub GraphQL SDL / etcd `.proto` | GraphQL SDL / gRPC `.proto` | PASS | 316 / 42 | `bearer_token` / `none` | 100/100 (`cargo test` + `score --binary` 100/100) |
| `coinbase.com` / `gitlab.com` / `npmjs.com` / `stackoverflow.com` | Bot-Gated Websites | REFUSED (`RC=11`) | 0 | - | Cloudflare/WAF 403/429 (supply authorized HAR 1.2 or official spec) |

## 5. Known Limitations & Workarounds

- **Bot-Protected Sites (`RC=11`)**: Sites behind Cloudflare Turnstile, DataDome, PerimeterX, or HTTP 403/429 walls are refused cleanly. Use an authorized browser HAR 1.2 export (`cli-anything synthesize capture.har`) or official OpenAPI/GraphQL/gRPC spec instead.
- **Multi-Page / Login-Gated SPAs**: Pass `--page /login` (or `--page /de/home/login-online-banking.html` for Sparkasse) to crawl secondary pages where login forms and authenticated JS bundles live.
- **Live Packet Recording & Replay**: Use `cli-anything capture proxy` (MITM proxy) or pass `--record-har <FILE>` (or set `<CLI>_RECORD_HAR=<FILE>`) on generated CLIs to record redacted HTTP request/response pairs for debugging and `cli-anything replay`.
