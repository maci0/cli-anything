# PRD-01: Target Ingestion, Multi-Platform Discovery & Auth Lifecycle Modeling

| Field | Value |
| :--- | :--- |
| **Document ID** | `PRD-01` |
| **Parent** | [PRD-00 Master](PRD-00-MASTER.md) |
| **Primary Crates** | `cli-anything-evidence` (L0), `cli-anything-ir` (L0), `cli-anything-inspect` (L1) |

---

## 1. Objective

Provide a unified, **100% deterministic pure-Rust**, evidence-backed ingestion and discovery pipeline (zero LLM calls) that accepts **websites**, **Android apps**, **iOS apps**, **desktop applications**, or **formal API specifications**, extracts their complete API/IPC surface and authentication state machine, and emits a canonical `TargetSpec` IR with full provenance, confidence scores, and explicit `ResidualUnknown`s.

---

## 2. Evidence, Determinism & Untrusted-Input Contract (Adopted from `morluto/rea` & `maci0/gauntlet`)

Every discovered fact (endpoint, header, parameter, auth step, response field, IPC method) MUST be linked to one or more `EvidenceRecord` entries:

```json
{
  "id": "ev_9f3c2a1b4d8e",
  "source_kind": "har_capture | openapi | graphql_sdl | js_bundle_ast | apk_manifest | proto_descriptor | ipa_plist | desktop_ipc",
  "locator": "session.har#entry[14]",
  "confidence": "verified | high | medium | inferred",
  "coverage": { "observed_requests": 12, "distinct_status_codes": [200, 404] },
  "limitations": ["No 429 or pagination edge case observed in capture"],
  "unknowns": [
    {
      "id": "unk_001",
      "kind": "pagination_cursor_param",
      "question": "Does GET /v1/items accept a cursor query parameter after page 1?",
      "suggested_action": "Capture a second page of items or provide OpenAPI spec"
    }
  ]
}
```

### Invariants
- **Determinism-First Extraction**: Parsing, AST traversal (`oxc_parser`), package inspection (APK/IPA/ASAR/plist/proto), path clustering, schema merging, and auth-flow synthesis run strictly in deterministic pure Rust (`BTreeMap`/sorted vectors; identical inputs yield byte-identical `TargetSpec` IR and `EvidenceId` hashes).
- **Zero Hallucination**: The synthesizer MUST NOT emit endpoints or required headers unsupported by an `EvidenceRecord`.
- **Result Budget Paging**: Large inspection outputs (for example JS bundle route inventories, APK class lists) honor `result_budget_bytes` (default `32 KiB`): when exceeded, full evidence is persisted to `evidence/ledger.jsonl` and a compact summary with Evidence ID + row counts + pagination cursor is returned.
- **Explicit Residual Unknowns**: Unresolved auth refresh paths, ambiguous types (`null` in all samples), or single-page lists remain tracked in `obligations.toml` until resolved or explicitly waived by the user.
- **Untrusted-Input & Workspace Containment (Gauntlet Standard)**:
  - Open inspected workspace/target files with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and verify `S_IFREG` via `fstat` on the open descriptor before reading (defeating TOCTOU symlink races and planted FIFOs).
  - Bound recursive directory/archive walks (max files `100,000`, max depth `12`, explicit per-file byte caps) so hostile trees or zip bombs cannot exhaust memory.
  - Normalize extracted identifiers/slugs with Unicode NFC (preserving non-ASCII letters/digits rather than collapsing distinct stems to identical ASCII hyphens) and sanitize control characters before persisting or displaying target-sourced metadata.
  - Run any optional authorized external helper (such as SHA-256-pinned `jadx` or `adb`) in its own OS process group with `10s` `WaitGrace`, bounded output capture (`Capped()`), and absolute-only `PATH` resolution.

---

## 3. Target-Specific Discovery Providers

### 3.1 Formal Specifications (`CleanRoom`)
Highest-fidelity zero-guesswork sources, ingested directly or merged with live captures:
- **OpenAPI 3.0 / 3.1 & Swagger 2.0** (JSON/YAML): endpoints, path/query/header/cookie params, `requestBody` media types, JSON Schemas, `securitySchemes`, `x-idempotent` extensions.
- **GraphQL SDL & Authorized Introspection JSON**: queries, mutations, subscriptions, input objects, Relay `PageInfo` / cursor conventions, persisted query manifests.
- **Protobuf (`.proto` & binary `FileDescriptorSet`) + gRPC Reflection**: exact service/method definitions, streaming cardinality (unary, server-stream, client-stream, bidi), wire field numbers & types.
- **AsyncAPI 2.x/3.x**: WebSocket / SSE channel schemas.
- **MCP Server Introspection**: import an existing MCP tool catalog and compile it into a standalone `clispec` v0.3 native binary.

### 3.2 Websites & Web Applications
1. **HAR 1.2 & Extended Cassette Import (`CleanRoom`)**:
   - Ingest HAR files exported from Chrome/Firefox/Safari DevTools, Playwright, or mitmproxy.
   - Automatic static-asset noise filter (drops `.css`, `.png`, `.woff2`, analytics beacons, telemetry domains using configurable allow/deny origin filters; preserves API origins even when cross-origin!).
   - Automatically identifies **multi-origin API topology** (e.g., SPA hosted on `app.example.com` calling `api.example.com` + `uploads.example.com` + `auth.example.com`).
2. **Guided Browser Capture (`CleanRoom` / Authorized Session)**:
   - Integrates with user's local browser via Chrome DevTools Protocol (CDP) or Playwright recording session (`cli-anything capture browser <url>`).
   - Human logs in themselves if authentication is required; `cli-anything` records network requests, WebSocket frames, SSE events, cookies, and optional DOM/hydration bootstrap data (`__NEXT_DATA__`, JSON-LD, RSC flight chunks).
   - **Checkpointed capture**: emits live endpoint discovery summary on `stderr` so user knows when all target flows have been observed.
3. **Static JS/TS Bundle & Source-Map Extraction (`AuthorizedDeep` or Open-Source)**:
   - Pure-Rust AST analysis via `oxc_parser` (matching `craft-anything` and `rust-anything`).
   - Detects `fetch()`, `axios`, `ky`, `graphql-request`, tRPC router definitions, OpenAPI client tables, GraphQL persisted-query hash maps, and `enum` / Zod / TypeScript schemas in source maps.
   - Identifies **dynamic bootstrap tokens** (e.g., Next.js `buildId`, CSRF meta tags, client version constants) and wires them as declarative pre-flight extractors.
4. **Protocol-Family Recognizers**:
   - REST/JSON, JSON:API, HAL, OData
   - GraphQL (standard POST, GET APQ persisted queries, batched arrays)
   - gRPC-Web (`application/grpc-web+proto`, `application/grpc-web-text`) & ConnectRPC
   - RPC envelopes: JSON-RPC 2.0, tRPC, Next.js Server Actions / RSC Flight, `batchexecute` RPC (strips XSSI prefixes `)]}'\n` cleanly without leaking wire framing to CLI output)
   - Server-Sent Events (`text/event-stream`) & WebSockets (`ws://`, `wss://`)

### 3.3 Android Applications (`AuthorizedDeep`, User-Owned / Debug Builds)
1. **Static Package Inspection (Pure Rust, zero JVM required for core pass)**:
   - Parse APK (ZIP) + binary `AndroidManifest.xml` (AXML) + `resources.arsc` (`network_security_config.xml` domains, deep-link schemes, exported activities/providers).
   - Detect embedded Protobuf `FileDescriptorSet` / Lite message descriptors, Retrofit/OkHttp/Ktor endpoint annotations, GraphQL Apollo persisted query manifests, and bundled OpenAPI/JSON assets.
   - Optional external provider bridge (SHA-256 pinned): `jadx` for decompiled Java/Kotlin API client interfaces on authorized packages.
2. **Debug Capture via Local Dev Proxy + ADB**:
   - `cli-anything capture android --device <serial>`: checks `adb devices`, verifies debuggable build / user-installed local dev CA in emulator/test device, routes traffic through `cli-anything`'s local Rust proxy, correlates with `logcat` request tags.
   - **Hard Policy Guard**: Refuses SSL-pinning bypass injection, Frida anti-detection hooks, or Play Integrity spoofing. If a target fails TLS handshake due to pinning, emits structured error `tls_pinned_target` with remediation guidance ("Use a debug build with `network_security_config` trusting user CA, or provide an authorized HAR/OpenAPI spec").

### 3.4 iOS Applications (`AuthorizedDeep`, User-Owned / Debug Builds)
1. **Static Bundle Inspection (Pure Rust)**:
   - Parse IPA / `.app` bundle: `Info.plist` (binary/XML plist), `ATS` (`NSAppTransportSecurity`) exceptions, `CFBundleURLTypes`, entitlements, embedded `.json`/`.plist`/`.proto`/GraphQL resource bundles, binary `NSKeyedArchive` metadata, and API client string/endpoint tables.
2. **Simulator Debug Capture**:
   - `cli-anything capture ios --simulator <udid>`: integrates with `xcrun simctl` on macOS for user-built Simulator binaries using a local Simulator-trusted dev CA certificate + local Rust HTTP/2 proxy.
   - **Hard Policy Guard**: Refuses App Attest / DeviceCheck spoofing, jailbreak bypasses, or FairPlay DRM decryption. Emits `attestation_unsupported` / `drm_protected` with actionable hints.

### 3.5 Desktop Applications (macOS, Linux, Windows)
Supports **all four desktop lift strategies** (extending `HKUDS/CLI-Anything` + `rea` + `craft-anything`):

| Strategy | Target Examples | Discovery Method | Generated Adapter |
| :--- | :--- | :--- | :--- |
| **1. Local Network / Loopback API** | Electron apps, local daemons (Ollama, Docker, Obsidian REST, Raycast extensions) | Local proxy, `.asar` JS AST inspection, OpenAPI/WS discovery | Wire-faithful HTTP/WS Rust client |
| **2. OS IPC & Scripting Bridge** | Linux D-Bus/MPRIS services, macOS AppleScript/JXA/URL-scheme apps, Windows COM/Named Pipes | D-Bus XML introspection (`org.freedesktop.DBus.Introspectable`), macOS `.sdef` scripting dictionaries, Electron preload IPC channel graph | Native Rust IPC client (`zbus`, `osascript`/JXA bridge, named pipes) |
| **3. Persisted-Format Lift** | Local document/project editors (SQLite, 3MF, SVG, Markdown vaults, JSON/YAML/Plist workspaces) | File-format schema & diff observation (before/after user action snapshots) | Direct transactional Rust parser/serializer + atomic file locking + optional app-as-oracle render check |
| **4. Scriptable Backend / CLI Lift** | Blender (`bpy`), GIMP, LibreOffice, FFmpeg, Android SDK | Backend binary/module capability introspection | Clean `clispec` v0.3 Rust facade over subprocess/socket backend |

---

## 4. Cross-Target Multi-Source Fusion

When multiple sources exist for the same service (e.g., Web HAR + OpenAPI spec + Authorized Android APK proto descriptors):
- **Source Priority Merge**: Formal typed schemas (`.proto` / OpenAPI / GraphQL SDL) supply strict types and enum sets; real wire captures (HAR / proxy) supply **ground-truth runtime headers, encoding, pagination, and auth transitions**.
- **Conflict Detection**: When an OpenAPI spec disagrees with live wire captures (extremely common in real services!), `cli-anything` trusts **observed wire truth**, logs a `SpecDriftEvidence` record, and surfaces the discrepancy in the synthesis report.
- **Cleanest Transport Selection**: If both a messy SSR HTML route and a clean mobile JSON/Protobuf endpoint implement the same capability, `cli-anything` ranks and proposes the cleaner transport with full traceability.

---

## 5. Authentication & Session State Machine Modeling

`cli-anything-inspect` analyzes captured sequences to synthesize a declarative `AuthSpec`:

1. **Detection Heuristics**:
   - Scans request headers (`Authorization: Bearer|Basic|Digest|AWS4-HMAC-SHA256`, `X-API-Key`, `Api-Key`, custom `X-*-Token`), cookies (`session`, `sid`, `__Secure-*`, `XSRF-TOKEN`), query tokens, and OAuth endpoints (`/oauth/authorize`, `/oauth/token`, `/.well-known/openid-configuration`).
   - Builds a **Dataflow Taint Graph**: traces tokens/cookies/CSRF values from login/bootstrap responses into subsequent API requests.
2. **Supported Auth Flows**:
   - `none`, `api_key`, `bearer_static`, `oauth2_pkce`, `oauth2_device_code`, `oauth2_client_credentials`, `basic`, `browser_session_cookies`, `csrf_double_submit`, `mtls`, `hmac_request_signing`.
3. **Session Lifecycle Requirements**:
   - Explicit `auth_check_endpoint` (lightweight read-only probe for `<cli> auth status`).
   - Explicit `refresh_strategy` with bounded retry (max 3 attempts: cached token -> reload keyring/disk -> refresh token behind single-flight lock -> fail with exit `3` `auth`).
   - Multi-profile support (`--profile <name>`, `XDG_CONFIG_HOME/<cli>/profiles.toml`) and OS Keyring storage (`keyring` crate, `chmod 600` fallback).

---

## 6. Path Parameterization & Schema Inference Engine

From raw captured URLs and JSON/Protobuf payloads:
- **Path Templating**: Clusters `/v1/users/4821/posts/99` and `/v1/users/7302/posts/14` into `/v1/users/{user_id}/posts/{post_id}` using UUID/numeric/ULID/slug/base64url tokenizers + semantic parent-noun naming (`users` -> `user_id`).
- **Schema Generalization**: Merges multiple observed JSON responses into a closed `clispec` v0.3 `output_fields` tree (marking fields missing in some responses as `nullable: true`, inferring enums for low-cardinality strings, preserving `integer` vs `number`, guarding 64-bit integer string/int representations).
- **Pagination Inference**: Detects `limit`/`per_page`/`pageSize`, `offset`/`page`, `cursor`/`after`/`next_cursor`/`pageToken`, and HTTP `Link` headers across consecutive requests to wire `clispec` Principle 6 (`cardinality: unbounded`, `pagination`, `fields_arg`).
- **Error Envelope Mapping**: Captures 4xx/5xx responses to map upstream error shapes cleanly onto `clispec` error kinds (`auth`, `not_found`, `conflict`, `rate_limit`, `usage`, `internal`) and `Retry-After` parsing.
