# Compatibility Matrix (`cli-anything`)

Living status document tracking deterministic synthesis, codegen, and `gate` verification across real-world websites, mobile apps, desktop installers, ecosystem packages, and API specifications.

> **Safety & Policy Note**: `cli-anything` never bypasses CAPTCHAs, Cloudflare/WAF bot challenges, DRM, SSL pinning, or hardware attestation. Sites returning HTTP 403/429 or challenge HTML exit deterministically with `RC=11` (`bot_challenge_required`). Binary/package targets require `--policy authorized-deep` for user-owned, open-source, or authorized artifacts.

## 1. Supported Target Formats & Ecosystems

| Category | Formats / Inputs | Status | Notes |
|---|---|---|---|
| **Live Web SPAs & MPAs** | `https://...` (Next.js, Nuxt, SvelteKit, Astro, Remix, React Router v7, TanStack Start, Angular, Vue/Vite, HTMX, HTML forms with fields/CSRF, SSR tables/comments, GraphQL, WebSocket/SSE, ATProto `/xrpc/`, published `/openapi.json` and Swagger UI) | Supported | Honors `<base href>`, `<script type="importmap">`, inline `import()`, Astro islands, TanStack manifests; recovers JS/HTML request shapes, password login (JSON or form-urlencoded), and live OpenAPI fused onto the fetch origin |
| **API Specifications** | OpenAPI 3.0/3.1 (JSON & YAML 1.2), Swagger 2.0, AsyncAPI 2.x/3.0, WSDL 1.1/2.0 SOAP XML, gRPC `.proto` (`google.api.http`), GraphQL SDL & Introspection JSON, Postman v2.1, HAR 1.2 | Supported | Pure-Rust parsers; 100% pass rate across 30+ enterprise specs (Stripe, GitHub, Kubernetes, OpenAI, DigitalOcean, CircleCI, Google APIs) |
| **Android & iOS Mobile** | `.apk` (Dalvik DEX, Flutter AOT, React Native Hermes, Xamarin `XABA`/LZ4, Rust/Go/C++ JNI `.so`), `.ipa` (Mach-O, `Info.plist`, binary plist, Flutter/RN) | Supported (`--policy authorized-deep`) | Extracts Google/OAuth2 scopes (`googleapis.com/auth/*`, `mail.google.com`), Retrofit/OkHttp/Ktor routes |
| **Desktop Installers & Binaries** | macOS `.dmg`, `.pkg` (XAR + `pbzx` + `odc` CPIO), `.app.zip`, `.app`; Linux `.deb` (`gz`/`xz`/`zst`/`bz2`), `.rpm` (`newc` & v4.12+ `07070X` stripped CPIO), `.AppImage`; Windows `.zip`/`.exe`/`.nupkg`; Electron `app.asar`; Tauri v1/v2; PyInstaller; standalone `.bz2`/`.xz`/`.zst` | Supported (`--policy authorized-deep`) | Pure-Rust decompression (`flate2`, `ruzstd`, `lzma-rust2`, `bzip2-rs`) with full BCJ filter support |
| **Ecosystem SDK Packages** | Python `.whl` (PyPI), npm `.tgz`, Rust `.crate` (crates.io), Ruby `.gem` (RubyGems), VS Code `.vsix`, JVM `.jar`/`.war` (incl. nested Spring Boot / OSGi JARs) | Supported (`--policy authorized-deep`) | Synthesizes API endpoints & auth schemes directly from published SDK packages |

## 2. Authentication Schemes Supported

| Scheme | Detection & Codegen | Notes |
|---|---|---|
| `OAuth2Pkce` (Multi-IdP) | Google (`accounts.google.com/gsi/client`, `/o/oauth2`, `googleapis.com/auth/*`), GitHub (`/login/oauth/authorize`), Microsoft/Entra ID (`login.microsoftonline.com`), Apple (`appleid.apple.com`), Discord (`discord.com/api/oauth2`), plus OpenAPI/mobile OAuth2 | Emitted as primary `auth` or in `auth_alternatives` |
| `PasswordLogin` | Detected from JS login request shapes (`js_shapes.rs`), HTML login forms, or OpenAPI `POST` login bodies | Generates `auth login --username <U> --password-stdin` with `0600` session storage, cookie rotation, optional form-urlencoded bodies, and login-page CSRF preflight |
| `BrowserSession` | CSRF headers, `credentials: "include"`, `/login` / `/auth/` / POST form actions | `COOKIE` env var + `auth status` |
| `BearerToken` / `ApiKey` / `BasicAuth` / `MutualTls` / `HmacSigning` | OpenAPI multi-auth, JS bundles, mobile & native binaries | Runtime fallback across `auth_alternatives` and full `--dry-run` redaction |

## 3. Tranco Top-1,000 Websites & Android APK Sweeps (`v0.7.0`, 2026-12-25)

### Tranco Top-1,000 Live Websites (`191.0s` total, 24 workers, `--max-crawl-secs 10 --max-bundles 8`)

| Metric | Count | Notes |
|---|---:|---|
| **PASS (`gate` 100/100)** | **347** | **100% of passing sites scored 100/100** (0 gate/codegen failures) |
| Bot-Challenge Refused (`RC=11`) | 121 | Cloudflare/WAF HTTP 403/429 or challenge HTML (refused per policy) |
| Static / No Frontend API (`RC=2`) | 175 | Static pages or non-API landing pages |
| Non-Web / Infra / Unreachable (`RC=9`) | 356 | DNS/CDN/telemetry/root-server apex domains without HTTPS web pages |
| Timeout (`>25s`) | 1 | Slow upstream response |
| **Reachable Non-Bot Pass Rate** | **347/522 (66.5%)** | Auth breakdown: `{'none': 163, 'browser_session': 108, 'bearer_token': 67, 'o_auth2_pkce': 9}` |

### 1,020-App Scale Sweep (`v0.8.1`, 2026-12-26 — 900 F-Droid Android APKs + 120 Top Native Desktop Apps)

- **Android APKs (`900` `INTERNET`-permission F-Droid APKs, `15.13 GB` scanned)**:
  - **851/900 PASS (`94.6%`)** — **39,260 API endpoints discovered**, **0 crashes, 0 codegen failures, 0 gate failures** (all 851 scored `100/100` on `gate`; 49 `no_api` offline/local-only apps).
  - **Auth breakdown (PASS)**: `none: 547`, `bearer_token: 95`, `o_auth2_pkce: 79`, `basic_auth: 74`, `api_key: 56`.
  - **Median timings (PASS)**: `synthesize = 177.4 ms`, `generate = 8.1 ms`, `gate = 19.0 ms`.
  - **Top APKs by endpoints**: `com.luc4n3x.levyra` (2,268), `com.plhery.peekdeliverytracker` (2,166, `o_auth2_pkce`), `com.enclavd.app` (1,803), `ca.leradar.app` (1,601), `app.simple.inure` (1,454), `com.fauxx.full` (1,366), `com.luchowl.flybook` (1,117), `chat.psstpsst.app` (919), `com.leadaxe.lxbox` (618, `o_auth2_pkce`), `dev.dimension.flare` (566, `o_auth2_pkce`).
- **Native Desktop Apps (`120` top Homebrew Cask `.dmg`/`.pkg`/`.zip` apps, `3.04 GB` scanned)**:
  - **53/60 downloaded PASS (`88.3%`)** — **0 crashes, 0 codegen failures, 0 gate failures** (`57` exceeded `150 MB` cap, `3` upstream download errors, `6` non-REST kernel/audio/offline apps, `1` pure USB CLI `android-platform-tools.zip`).
  - **Top native apps by endpoints**: `magpie` (257, `api_key`), `openvpn-connect` (246, `basic_auth`), `windows-app` (182, `bearer_token`), `signal` (105), `1password-cli` (93, `api_key`), `codexbar` (63, `api_key`), `unsloth` (49, `api_key`), `android-commandlinetools` (36, `basic_auth`), `iterm2` (30), `ngrok` (20, `api_key`).

### Android APKs Featured Sweep (`21/21 PASS` in `6.3s` total for `892 MB` — `142 MB/s` end-to-end)

All 21 open-source APKs (`8.6 MB`–`103.7 MB` across Dalvik DEX, Flutter AOT, Kotlin/Retrofit/Ktor, Go/Rust/C++ JNI, and OAuth2) passed `synthesize --policy authorized-deep` → `generate` → `gate` (`100/100`, 0 failures):

| APK | Size | Endpoints | Primary Auth | `synthesize` | `generate` | `gate` |
|---|---:|---:|---|---:|---:|---:|
| `element-x` | `83.8 MB` | 248 | `bearer_token` | `1,514.6 ms` | `26.1 ms` | `38.3 ms` |
| `fairemail` | `27.1 MB` | 221 | `o_auth2_pkce` | `527.5 ms` | `20.1 ms` | `34.0 ms` |
| `thunder-flutter` | `33.9 MB` | 161 | `bearer_token` | `284.9 ms` | `17.1 ms` | `28.4 ms` |
| `breezy-weather` | `14.4 MB` | 114 | `api_key` | `295.2 ms` | `18.5 ms` | `29.3 ms` |
| `tusky` | `20.0 MB` | 91 | `o_auth2_pkce` | `188.4 ms` | `7.7 ms` | `14.1 ms` |
| `newpipe` | `16.2 MB` | 72 | `none` | `369.3 ms` | `18.7 ms` | `28.6 ms` |
| `tailscale-go` | `102.9 MB` | 67 | `bearer_token` | `480.7 ms` | `14.8 ms` | `28.0 ms` |
| `ankidroid` | `35.2 MB` | 59 | `bearer_token` | `687.2 ms` | `17.4 ms` | `22.1 ms` |
| `streetcomplete` | `78.5 MB` | 55 | `o_auth2_pkce` | `857.3 ms` | `12.1 ms` | `22.6 ms` |
| `immich` | `63.4 MB` | 40 | `o_auth2_pkce` | `527.0 ms` | `10.2 ms` | `22.4 ms` |
| `bitwarden` | `95.8 MB` | 39 | `bearer_token` | `572.6 ms` | `14.6 ms` | `28.0 ms` |
| `nextcloud` | `103.7 MB` | 30 | `basic_auth` | `676.5 ms` | `14.7 ms` | `26.5 ms` |
| `rustdesk-flutter` | `26.4 MB` | 30 | `bearer_token` | `851.7 ms` | `10.2 ms` | `20.1 ms` |
| `home-assistant` | `30.6 MB` | 24 | `o_auth2_pkce` | `1,093.5 ms` | `8.5 ms` | `16.3 ms` |
| `davx5` | `17.4 MB` | 23 | `o_auth2_pkce` | `293.5 ms` | `14.5 ms` | `21.6 ms` |
| `outertune` | `9.6 MB` | 18 | `o_auth2_pkce` | `273.3 ms` | `8.1 ms` | `21.3 ms` |
| `syncthing` | `48.7 MB` | 17 | `api_key` | `722.8 ms` | `13.0 ms` | `22.3 ms` |
| `organicmaps` | `63.1 MB` | 12 | `none` | `595.0 ms` | `10.5 ms` | `21.5 ms` |
| `jellyfin` | `8.6 MB` | 11 | `none` | `333.1 ms` | `10.4 ms` | `26.7 ms` |
| `localsend-flutter` | `37.8 MB` | 3 | `none` | `305.5 ms` | `5.1 ms` | `23.3 ms` |
| `fossify-gallery` | `15.1 MB` | 1 | `none` | `284.5 ms` | `10.6 ms` | `24.7 ms` |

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
| `edgeprop.sg` condo/HDB rent search | Public Next.js SSR HTML | PASS | 1 | `none` | `__NEXT_DATA__` listings; first-party `/listing/_next/static/*` 403 recorded as `unk_web_bundle_bot_challenge` |
| `era.com.sg/property-for-rent` | Public App Router HTML | PASS | 2 | `browser_session` | JSON-LD `ItemList` + RSC `filters`; generated CLI parses listing JSON-LD live |
| `99.co` homepage | Public Next.js + `/api/v1|v10/web/*` | PASS | 13 | `none` | Image CDN `/v3/<id>` paths filtered; `/singapore/rent` is `RC=11` |
| `srx.com.sg` / `propertyguru.com.sg` | Bot-Gated Websites | REFUSED (`RC=11`) | 0 | - | HTTP 403 challenge HTML; challenge-only HAR also `RC=11` |

## 5. Known Limitations & Workarounds

- **Bot-Protected Sites (`RC=11`)**: Sites behind Cloudflare Turnstile, DataDome, PerimeterX, or HTTP 403/429 walls are refused cleanly. Use an authorized browser HAR 1.2 export (`cli-anything synthesize capture.har`) or official OpenAPI/GraphQL/gRPC spec instead. Public SSR HTML remains usable when the document itself is reachable; challenged first-party bundles are skipped with `unk_web_bundle_bot_challenge`.
- **Multi-Page / Login-Gated SPAs**: Pass `--page /login` (or `--page /de/home/login-online-banking.html` for Sparkasse) to crawl secondary pages where login forms and authenticated JS bundles live.
- **Live Packet Recording & Replay**: Use `cli-anything capture proxy` (MITM proxy) or pass `--record-har <FILE>` (or set `<CLI>_RECORD_HAR=<FILE>`) on generated CLIs to record redacted HTTP request/response pairs for debugging and `cli-anything replay`.
