//! Authorized-Deep static inspection for Android APK and iOS IPA/bundle archives.
//!
//! Pure-Rust ZIP archive reader (EOCD + ZIP64 + Central Directory + Local File Headers)
//! supporting STORED (method 0) and bounded DEFLATE (method 8) decompression, binary AXML
//! string pools, Apple `bplist00`, and Dalvik DEX string pools without `unsafe` code.
//! Strictly read-only static inspection — never patches binaries or bypasses SSL pinning.

use crate::{SynthesisBundle, derive_command_path, describe_verb, enforce_policy, extract_js_routes};
use cli_anything_evidence::{
    Confidence, ErrorKind, EvidenceLedger, EvidenceRecord, ResidualUnknown, SourceKind, ToolError,
};
use cli_anything_ir::clispec::{Cardinality, Effects, OutputKind};
use cli_anything_ir::{
    AuthFlow, EndpointSpec, ParamLocation, ParamSpec, PolicyMode, TargetKind, TargetSpec,
};
use flate2::read::DeflateDecoder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::Read;
use std::sync::OnceLock;

/// Summary of static inspection of an Android APK archive (`AuthorizedDeep`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidApkReport {
    pub entries: Vec<String>,
    pub endpoints: Vec<String>,
    pub proto_files: Vec<String>,
    pub has_network_security_config: bool,
    pub has_android_manifest: bool,
}

/// Summary of static inspection of an iOS IPA archive (`AuthorizedDeep`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosBundleReport {
    pub entries: Vec<String>,
    pub bundle_id: Option<String>,
    pub url_schemes: Vec<String>,
    pub ats_domains: Vec<String>,
    pub endpoints: Vec<String>,
}

/// Deterministic authorized capture setup plan for Android (`adb`) or iOS Simulator (`xcrun`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCapturePlan {
    pub platform: String,
    pub tool: String,
    pub available: bool,
    pub commands: Vec<String>,
    pub policy_notes: Vec<String>,
}

#[derive(Debug)]
struct ZipEntry<'a> {
    name: String,
    compression_method: u16,
    data: Option<Cow<'a, [u8]>>,
}

const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_EOCD_LOCATOR: u32 = 0x0706_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const SIG_CD_HEADER: u32 = 0x0201_4b50;
const SIG_LOCAL_HEADER: u32 = 0x0403_4b50;

/// Strict per-entry decompression cap (16 MiB) for generic text/XML entries preventing ZIP bombs.
const MAX_DECOMPRESSED_ENTRY_BYTES: usize = 16 * 1024 * 1024;
/// Elevated per-entry decompression cap (128 MiB) for primary mobile binaries and bundles
/// (Mach-O executables, Flutter `libapp.so`/`App.framework/App`, React Native bundles,
/// Xamarin assembly stores, and app-owned native `.so` libraries).
const MAX_PRIMARY_BINARY_ENTRY_BYTES: usize = 128 * 1024 * 1024;
/// Upper bound on a single LZ4-decompressed Xamarin `XALZ` assembly payload (32 MiB).
const MAX_XALZ_ASSEMBLY_BYTES: usize = 32 * 1024 * 1024;
/// Upper bound on Dalvik DEX string_ids count to prevent OOM on malformed headers.
const MAX_DEX_STRING_IDS: usize = 500_000;
/// Upper bound on a single Dalvik DEX string payload (64 KiB).
const MAX_DEX_STRING_BYTES: usize = 64 * 1024;
/// Upper bound on Hermes bytecode string table entries to prevent OOM on malformed headers.
const MAX_HERMES_STRING_COUNT: usize = 500_000;
/// Upper bound on a single Hermes bytecode string payload (64 KiB).
const MAX_HERMES_STRING_BYTES: usize = 64 * 1024;
/// Hermes bytecode file magic (`c6 1f bc 03 c1 03 19 1f`).
const HERMES_BYTECODE_MAGIC: [u8; 8] = [0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f];
/// Deterministic ABI preference order for Android native libraries.
const PREFERRED_APK_ABIS: &[&str] = &["arm64-v8a", "armeabi-v7a", "x86_64", "x86"];
/// Deterministic ABI preference order for Flutter AOT snapshots (`libapp.so`).
const FLUTTER_LIBAPP_PRIORITY: &[&str] = &[
    "lib/arm64-v8a/libapp.so",
    "lib/armeabi-v7a/libapp.so",
    "lib/x86_64/libapp.so",
    "lib/x86/libapp.so",
];

#[derive(Debug, Default, Clone)]
struct MobileAuthHints {
    has_api_key_header: bool,
    has_basic_auth: bool,
    has_bearer_auth: bool,
    has_google_oauth: bool,
    google_oauth_scopes: BTreeSet<String>,
}

impl MobileAuthHints {
    fn merge(&mut self, other: Self) {
        self.has_api_key_header |= other.has_api_key_header;
        self.has_basic_auth |= other.has_basic_auth;
        self.has_bearer_auth |= other.has_bearer_auth;
        self.has_google_oauth |= other.has_google_oauth;
        for scope in other.google_oauth_scopes {
            if self.google_oauth_scopes.len() >= 16 {
                break;
            }
            self.google_oauth_scopes.insert(scope);
        }
    }
}

#[derive(Clone, Copy)]
enum ApkBinaryEntryKind {
    FlutterLibapp,
    ReactNativeBundle,
    XamarinAssembly,
    NativeSo,
    Dex,
}

fn scan_apk_binary_entry(
    kind: ApkBinaryEntryKind,
    payload: &[u8],
    endpoints: &mut BTreeSet<String>,
    auth_hints: &mut MobileAuthHints,
) {
    match kind {
        ApkBinaryEntryKind::FlutterLibapp => {
            extract_flutter_libapp_endpoints(payload, endpoints, auth_hints);
        }
        ApkBinaryEntryKind::ReactNativeBundle => {
            extract_react_native_bundle_endpoints(payload, endpoints, auth_hints);
        }
        ApkBinaryEntryKind::XamarinAssembly => {
            extract_xamarin_assembly_endpoints(payload, endpoints, auth_hints);
        }
        ApkBinaryEntryKind::NativeSo => {
            extract_native_so_endpoints(payload, endpoints, auth_hints);
        }
        ApkBinaryEntryKind::Dex => {
            for_each_dex_string(payload, |s| {
                collect_endpoints_from_dex_string(&s, endpoints);
                extract_atproto_xrpc_from_string(&s, endpoints);
                record_auth_hints_from_string(&s, auth_hints);
            });
        }
    }
}

/// Inspects raw Android APK bytes (ZIP archive) under `AuthorizedDeep` policy.
///
/// Strictly refuses execution in `CleanRoom` mode and never performs SSL-pinning bypasses.
/// Supports Dalvik DEX (`classes*.dex`), binary AXML (`AndroidManifest.xml`), Flutter AOT
/// snapshots (`lib/<abi>/libapp.so`, deterministically selecting one ABI preferring `arm64-v8a`),
/// React Native bundles (`assets/index.android.bundle`, plain JS or Hermes bytecode),
/// Xamarin / .NET Android assembly stores (`assemblies.blob`, `libassemblies*.blob.so`,
/// `libassembly-store.so`, `assemblies/*.dll`), and app-owned native `lib/<abi>/lib*.so`.
pub fn inspect_android_apk_bytes(
    source_name: &str,
    apk_bytes: &[u8],
    policy: PolicyMode,
) -> Result<AndroidApkReport, ToolError> {
    inspect_android_apk_with_hints(source_name, apk_bytes, policy).map(|(report, _)| report)
}

fn inspect_android_apk_with_hints(
    source_name: &str,
    apk_bytes: &[u8],
    policy: PolicyMode,
) -> Result<(AndroidApkReport, MobileAuthHints), ToolError> {
    enforce_policy("android-apk", policy)?;

    let header_entries = parse_zip_entries_filtered(source_name, apk_bytes, |_| false)?;
    let selected_libapp = select_preferred_flutter_libapp(&header_entries);
    let preferred_abi = select_preferred_apk_abi(&header_entries);

    let zip_entries = parse_zip_entries_with_options(
        source_name,
        apk_bytes,
        |name| {
            let lower = name.to_ascii_lowercase();
            if is_noise_apk_entry(&lower) {
                return false;
            }
            lower.ends_with(".dex")
                || lower == "androidmanifest.xml"
                || lower.ends_with("/androidmanifest.xml")
                || lower == "resources.arsc"
                || is_scannable_text_entry(&lower)
                || selected_libapp.as_deref() == Some(name)
                || is_react_native_bundle_entry(&lower)
                || is_selected_xamarin_entry(&lower, preferred_abi.as_deref())
                || is_app_owned_so_entry(&lower, preferred_abi.as_deref())
        },
        |name| {
            let lower = name.to_ascii_lowercase();
            selected_libapp.as_deref() == Some(name)
                || is_react_native_bundle_entry(&lower)
                || is_selected_xamarin_entry(&lower, preferred_abi.as_deref())
                || is_app_owned_so_entry(&lower, preferred_abi.as_deref())
        },
    )?;
    let mut entries = Vec::with_capacity(zip_entries.len());
    let mut endpoints = BTreeSet::new();
    let mut auth_hints = MobileAuthHints::default();
    let mut proto_files = Vec::new();
    let mut has_network_security_config = false;
    let mut has_android_manifest = false;
    let mut binary_tasks: Vec<(&str, ApkBinaryEntryKind, &[u8])> = Vec::new();

    for entry in &zip_entries {
        entries.push(entry.name.clone());
        let lower = entry.name.to_ascii_lowercase();

        if entry.name == "AndroidManifest.xml" || lower.ends_with("/androidmanifest.xml") {
            has_android_manifest = true;
        }
        if lower.contains("network_security_config") {
            has_network_security_config = true;
        }
        if lower.ends_with(".proto") {
            proto_files.push(entry.name.clone());
        }

        if let Some(payload) = entry.data.as_deref() {
            if selected_libapp.as_deref() == Some(entry.name.as_str()) && is_elf_magic(payload) {
                binary_tasks.push((&entry.name, ApkBinaryEntryKind::FlutterLibapp, payload));
            } else if is_react_native_bundle_entry(&lower) {
                binary_tasks.push((&entry.name, ApkBinaryEntryKind::ReactNativeBundle, payload));
            } else if is_selected_xamarin_entry(&lower, preferred_abi.as_deref()) {
                binary_tasks.push((&entry.name, ApkBinaryEntryKind::XamarinAssembly, payload));
            } else if is_app_owned_so_entry(&lower, preferred_abi.as_deref())
                && is_elf_magic(payload)
            {
                binary_tasks.push((&entry.name, ApkBinaryEntryKind::NativeSo, payload));
            } else if is_dex_magic(payload) {
                binary_tasks.push((&entry.name, ApkBinaryEntryKind::Dex, payload));
            } else if is_binary_axml(payload)
                || (lower == "resources.arsc" && is_android_arsc(payload))
            {
                for s in extract_axml_strings(payload) {
                    collect_urls_from_text(&s, &mut endpoints);
                }
            } else if is_scannable_text_entry(&lower) {
                let is_js = lower.ends_with(".js") || lower.ends_with(".mjs");
                let is_json = lower.ends_with(".json");
                let text = match std::str::from_utf8(payload) {
                    Ok(s) => Cow::Borrowed(s),
                    Err(_) => String::from_utf8_lossy(payload),
                };
                if is_json && is_aboutlibraries_json(&text) {
                    continue;
                }
                record_auth_hints_from_text(&text, &mut auth_hints);
                if is_js {
                    collect_endpoints_from_text(&text, &mut endpoints);
                    extract_atproto_xrpc_from_text(&text, &mut endpoints);
                } else {
                    collect_urls_from_text(&text, &mut endpoints);
                }
            }
        }
    }

    // Sort binary entries by entry name so parallel execution merges in strictly deterministic order.
    binary_tasks.sort_by(|a, b| a.0.cmp(b.0));

    let avail = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get);
    let num_threads = if binary_tasks.len() >= 2 && avail >= 2 {
        avail.min(binary_tasks.len())
    } else {
        1
    };

    if num_threads <= 1 {
        for &(_, kind, payload) in &binary_tasks {
            scan_apk_binary_entry(kind, payload, &mut endpoints, &mut auth_hints);
        }
    } else {
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let tasks_ref = binary_tasks.as_slice();
        let mut results: Vec<(usize, BTreeSet<String>, MobileAuthHints)> =
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(num_threads - 1);
                for _ in 1..num_threads {
                    let next_ref = &next_idx;
                    handles.push(scope.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let idx = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some(&(_, kind, payload)) = tasks_ref.get(idx) else {
                                break;
                            };
                            let mut ep = BTreeSet::new();
                            let mut hints = MobileAuthHints::default();
                            scan_apk_binary_entry(kind, payload, &mut ep, &mut hints);
                            local.push((idx, ep, hints));
                        }
                        local
                    }));
                }

                // Caller thread participates in work-stealing loop.
                let mut all = Vec::with_capacity(tasks_ref.len());
                loop {
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&(_, kind, payload)) = tasks_ref.get(idx) else {
                        break;
                    };
                    let mut ep = BTreeSet::new();
                    let mut hints = MobileAuthHints::default();
                    scan_apk_binary_entry(kind, payload, &mut ep, &mut hints);
                    all.push((idx, ep, hints));
                }

                for handle in handles {
                    if let Ok(local) = handle.join() {
                        all.extend(local);
                    }
                }
                all
            });

        // Merge in sorted entry-name order (`task_idx` 0..binary_tasks.len()).
        results.sort_by_key(|(idx, _, _)| *idx);
        for (_, ep, hints) in results {
            endpoints.extend(ep);
            auth_hints.merge(hints);
        }
    }

    proto_files.sort();

    Ok((
        AndroidApkReport {
            entries,
            endpoints: endpoints.into_iter().collect(),
            proto_files,
            has_network_security_config,
            has_android_manifest,
        },
        auth_hints,
    ))
}

/// Synthesizes a deterministic [`TargetSpec`] and [`EvidenceLedger`] from raw Android APK bytes.
///
/// Strictly enforces `AuthorizedDeep` policy (refusing `CleanRoom` with [`ErrorKind::PolicyDenied`])
/// and guarantees unique, collision-free `clispec` v0.3 command paths scoring 100/100.
pub fn synthesize_from_apk_bytes(
    cli_name: &str,
    source_name: &str,
    apk_bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let (report, auth_hints) = inspect_android_apk_with_hints(source_name, apk_bytes, policy)?;
    if report.endpoints.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("no API endpoints or base URLs discovered in APK '{source_name}'"),
        )
        .with_hint(
            "Verify the APK contains classes.dex or config resources with API endpoints, or supply an authorized HAR capture",
        ));
    }

    let (base_url, extra_origins) =
        extract_distinct_api_origins(&report.endpoints, &[cli_name, source_name]);

    let mut path_templates = BTreeSet::new();
    for raw in &report.endpoints {
        if let Some(norm) = normalize_apk_endpoint_path(raw) {
            path_templates.insert(norm);
        }
    }
    if path_templates.is_empty() {
        path_templates.insert("/".to_string());
    }

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::with_capacity(path_templates.len());
    let mut seen_commands: BTreeSet<String> = [
        "schema".to_string(),
        "doctor".to_string(),
        "completions".to_string(),
        "auth status".to_string(),
    ]
    .into_iter()
    .collect();

    let auth = infer_mobile_auth_flow(cli_name, &base_url, &path_templates, &auth_hints);

    for path_template in path_templates {
        let (method, effects, destructive) = infer_mobile_http_method(&path_template);
        let command_path = unique_apk_command_path(method, &path_template, &mut seen_commands);
        let params = extract_path_params(&path_template);

        let rec = EvidenceRecord::new(
            SourceKind::ApkManifest,
            format!("{source_name}#{method}:{path_template}"),
            format!("{method} {path_template} -> {command_path}"),
            Confidence::Medium,
            serde_json::json!({
                "method": method,
                "path_template": path_template,
                "command_path": command_path,
                "source": "static_apk",
            }),
        );
        let ev_id = ledger.insert(rec);

        endpoints.push(EndpointSpec {
            command_path: command_path.clone(),
            description: format!("{} {}", describe_verb(&command_path), path_template),
            method: method.to_string(),
            path_template,
            effects,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            destructive,
            idempotency_header: None,
            static_headers: Vec::new(),
            params,
            output_fields: Vec::new(),
            media_type: None,
            evidence_ids: vec![ev_id],
        });
    }

    let mut unknowns = vec![ResidualUnknown {
        id: "unk_apk_wire_capture".to_string(),
        kind: "runtime_wire_capture".to_string(),
        question: "Static APK endpoints require an authorized runtime capture to verify live wire headers, auth flows, and response schemas.".to_string(),
        suggested_action: "Record an authorized HAR or proxy capture against a debug build to verify headers and auth (never bypass SSL pinning).".to_string(),
        resolved: false,
    }];
    if report.has_network_security_config {
        unknowns.push(ResidualUnknown {
            id: "unk_apk_pinning".to_string(),
            kind: "network_security_config".to_string(),
            question: "APK includes network_security_config.xml; TLS pinning policies may apply.".to_string(),
            suggested_action: "Use an authorized debug build or official API credentials; do not bypass SSL pinning.".to_string(),
            resolved: false,
        });
    }

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!("Static Android APK CLI synthesized for {base_url}"),
            kind: TargetKind::Android,
            policy,
            base_url,
            extra_origins,
            auth,
            auth_alternatives: Vec::new(),
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
}

fn segment_matches_action_verb(seg: &str, verb: &str) -> bool {
    seg == verb
        || seg
            .strip_prefix(verb)
            .is_some_and(|rest| rest.starts_with('-') || rest.starts_with('_'))
}

/// Infers an HTTP method, side-effect classification, and destructive flag for a statically
/// discovered mobile endpoint path instead of defaulting every route to `GET`.
fn infer_mobile_http_method(path_template: &str) -> (&'static str, Effects, bool) {
    if path_template == "/graphql"
        || path_template.starts_with("/graphql/")
        || is_grpc_method_path(path_template)
    {
        return ("POST", Effects::NonIdempotent, false);
    }

    if let Some(nsid) = path_template.strip_prefix("/xrpc/")
        && let Some(method_name) = nsid.rsplit('.').next()
    {
        let lower_m = method_name.to_ascii_lowercase();
        if lower_m.starts_with("create")
            || lower_m.starts_with("delete")
            || lower_m.starts_with("put")
            || lower_m.starts_with("update")
            || lower_m.starts_with("send")
            || lower_m.starts_with("refresh")
            || lower_m.starts_with("upload")
            || lower_m.starts_with("mute")
            || lower_m.starts_with("unmute")
        {
            return ("POST", Effects::NonIdempotent, lower_m.starts_with("delete"));
        }
        return ("GET", Effects::ReadOnly, false);
    }

    let last_static = path_template
        .split('/')
        .rfind(|s| !s.is_empty() && !s.starts_with('{'))
        .map(str::to_ascii_lowercase);

    if let Some(last) = last_static.as_deref() {
        const DELETE_VERBS: &[&str] = &["delete", "remove", "revoke"];
        if DELETE_VERBS
            .iter()
            .any(|v| segment_matches_action_verb(last, v))
        {
            return ("DELETE", Effects::Idempotent, true);
        }

        if segment_matches_action_verb(last, "put") {
            return ("PUT", Effects::Idempotent, false);
        }

        const PATCH_VERBS: &[&str] = &["update", "edit"];
        if PATCH_VERBS
            .iter()
            .any(|v| segment_matches_action_verb(last, v))
        {
            return ("PATCH", Effects::Idempotent, false);
        }

        const POST_VERBS: &[&str] = &[
            "login",
            "signin",
            "sign-in",
            "authenticate",
            "logout",
            "signout",
            "sign-out",
            "create",
            "register",
            "upload",
            "block",
            "follow",
            "verify",
        ];
        if POST_VERBS
            .iter()
            .any(|v| segment_matches_action_verb(last, v))
        {
            return ("POST", Effects::NonIdempotent, false);
        }
    }

    ("GET", Effects::ReadOnly, false)
}

fn cli_env_prefix(cli_name: &str) -> String {
    let mut out = String::with_capacity(cli_name.len());
    let mut prev_underscore = false;
    for ch in cli_name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "API".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Single-pass `RegexSet` (Aho–Corasick literal prefilter + multi-pattern DFA:
/// <https://en.wikipedia.org/wiki/Aho%E2%80%93Corasick_algorithm>) for DEX/native mobile auth hints,
/// eliminating per-string `to_ascii_lowercase()` heap allocations across 100k–500k DEX strings.
static MOBILE_AUTH_SET: std::sync::LazyLock<Option<regex::RegexSet>> =
    std::sync::LazyLock::new(|| {
        regex::RegexSet::new([
            r"(?i)^x-api-key$",                                           // 0
            r#"(?i)(?:["']x-api-key["']|x-api-key:)"#,                    // 1
            r"(?i)(?:authorization: basic|www-authenticate: basic|^basic_?auth$)", // 2
            r"(?i)(?:authorization: bearer|com\.atproto\.server\.createsession|/api/v3/user/login|/api/authorize)", // 3
            r"(?i)(?:accounts\.google\.com/o/oauth2|oauth2\.googleapis\.com/token|googleapis\.com/oauth2/|com\.googleusercontent\.apps\.)", // 4
            r"https://www\.googleapis\.com/auth/",                        // 5
            r"https://mail\.google\.com/",                                // 6
        ])
        .ok()
    });

fn record_auth_hints_from_string(s: &str, hints: &mut MobileAuthHints) {
    let trimmed = s.trim();
    if trimmed.len() < 8 || trimmed.len() > 2048 {
        return;
    }
    if hints.has_api_key_header
        && hints.has_basic_auth
        && hints.has_bearer_auth
        && hints.has_google_oauth
        && hints.google_oauth_scopes.len() >= 16
    {
        return;
    }
    let Some(set) = MOBILE_AUTH_SET.as_ref() else {
        return;
    };
    let m = set.matches(trimmed);
    if !m.matched_any() {
        return;
    }
    if m.matched(0) || m.matched(1) {
        hints.has_api_key_header = true;
    }
    if m.matched(2) {
        hints.has_basic_auth = true;
    }
    if m.matched(3) {
        hints.has_bearer_auth = true;
    }
    if m.matched(4) {
        hints.has_google_oauth = true;
    }
    if m.matched(5)
        && hints.google_oauth_scopes.len() < 16
        && let Some(idx) = s.find("https://www.googleapis.com/auth/")
    {
        let scope: String = s[idx..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '_' | '-'))
            .collect();
        if scope.len() > "https://www.googleapis.com/auth/".len() {
            hints.has_google_oauth = true;
            hints.google_oauth_scopes.insert(scope);
        }
    }
    if m.matched(6) && hints.google_oauth_scopes.len() < 16 {
        hints.has_google_oauth = true;
        hints.google_oauth_scopes.insert("https://mail.google.com/".to_string());
    }
}

fn record_auth_hints_from_text(text: &str, hints: &mut MobileAuthHints) {
    if !hints.has_api_key_header
        && (text.contains("X-API-Key")
            || text.contains("x-api-key")
            || text.contains("X-Api-Key")
            || text.contains("X-API-KEY"))
    {
        hints.has_api_key_header = true;
    }
    if !hints.has_basic_auth
        && (text.contains("Authorization: Basic")
            || text.contains("authorization: basic")
            || text.contains("WWW-Authenticate: Basic"))
    {
        hints.has_basic_auth = true;
    }
    if !hints.has_bearer_auth
        && (text.contains("Authorization: Bearer")
            || text.contains("authorization: bearer")
            || text.contains("com.atproto.server.createSession")
            || text.contains("/api/v3/user/login")
            || text.contains("/api/authorize"))
    {
        hints.has_bearer_auth = true;
    }
    if !hints.has_google_oauth
        && (text.contains("accounts.google.com/o/oauth2")
            || text.contains("oauth2.googleapis.com/token")
            || text.contains("googleapis.com/oauth2/")
            || text.contains("com.googleusercontent.apps."))
    {
        hints.has_google_oauth = true;
    }
    if text.contains("https://mail.google.com/") && hints.google_oauth_scopes.len() < 16 {
        hints.has_google_oauth = true;
        hints.google_oauth_scopes.insert("https://mail.google.com/".to_string());
    }
    if text.contains("https://www.googleapis.com/auth/") {
        let mut cursor = 0usize;
        while hints.google_oauth_scopes.len() < 16
            && let Some(rel) = text[cursor..].find("https://www.googleapis.com/auth/")
        {
            let start = cursor + rel;
            let scope: String = text[start..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '_' | '-'))
                .collect();
            if scope.len() > "https://www.googleapis.com/auth/".len() {
                hints.has_google_oauth = true;
                hints.google_oauth_scopes.insert(scope);
            }
            cursor = start + "https://www.googleapis.com/auth/".len();
        }
    }
}

/// Infers `AuthFlow` (`OAuth2Pkce`, `BearerToken`, `ApiKey`, or `BasicAuth`) uniformly across
/// Android APK and iOS IPA from statically discovered endpoint paths and binary/text auth hints.
fn infer_mobile_auth_flow(
    cli_name: &str,
    base_url: &str,
    path_templates: &BTreeSet<String>,
    hints: &MobileAuthHints,
) -> AuthFlow {
    let base = base_url.trim_end_matches('/');
    let mut oauth_authorize: Option<&str> = None;
    let mut oauth_token: Option<&str> = None;
    let mut has_auth_or_login = false;
    let mut has_api_key_path = false;
    let mut has_basic_path = false;
    let mut refresh_path: Option<&str> = None;

    for path in path_templates {
        let lower = path.to_ascii_lowercase();
        if oauth_authorize.is_none()
            && (lower.contains("/oauth/authorize") || lower.contains("/oauth2/authorize"))
        {
            oauth_authorize = Some(path.as_str());
        }
        if oauth_token.is_none()
            && (lower.contains("/oauth/token") || lower.contains("/oauth2/token"))
        {
            oauth_token = Some(path.as_str());
        }
        if lower.contains("/auth/")
            || lower == "/auth"
            || lower.ends_with("/login")
            || lower.contains("/login/")
            || lower.ends_with("/signin")
            || lower.ends_with("/sign-in")
            || lower.ends_with("/authenticate")
            || lower.ends_with("/authorize")
            || lower.contains("/api/v3/user/login")
            || lower.contains("com.atproto.server.createsession")
        {
            has_auth_or_login = true;
        }
        if lower.contains("/api-key") || lower.contains("/apikey") || lower.contains("/api_key") {
            has_api_key_path = true;
        }
        if lower.contains("/basic-auth")
            || lower.ends_with("/auth/basic")
            || lower.contains("/auth/basic/")
        {
            has_basic_path = true;
        }
        if refresh_path.is_none()
            && (lower.ends_with("/auth/refresh")
                || lower.ends_with("/token/refresh")
                || lower.contains("com.atproto.server.refreshsession"))
        {
            refresh_path = Some(path.as_str());
        }
    }

    if oauth_authorize.is_some() || oauth_token.is_some() {
        let auth_p = oauth_authorize.unwrap_or("/oauth/authorize");
        let tok_p = oauth_token.unwrap_or("/oauth/token");
        let scopes: Vec<String> = hints.google_oauth_scopes.iter().cloned().collect();
        return AuthFlow::OAuth2Pkce {
            authorize_url: format!("{base}{auth_p}"),
            token_url: format!("{base}{tok_p}"),
            scopes,
        };
    }

    if hints.has_google_oauth || base.eq_ignore_ascii_case("https://accounts.google.com") {
        let scopes = if hints.google_oauth_scopes.is_empty() {
            vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ]
        } else {
            hints.google_oauth_scopes.iter().cloned().collect()
        };
        return AuthFlow::OAuth2Pkce {
            authorize_url: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
            token_url: "https://oauth2.googleapis.com/token".to_string(),
            scopes,
        };
    }

    let env_prefix = cli_env_prefix(cli_name);

    if has_auth_or_login {
        return AuthFlow::BearerToken {
            env_var: format!("{env_prefix}_TOKEN"),
            refresh_url: refresh_path.map(|p| format!("{base}{p}")),
        };
    }

    if hints.has_api_key_header || has_api_key_path {
        return AuthFlow::ApiKey {
            placement: ParamLocation::Header,
            name: "X-API-Key".to_string(),
            env_var: format!("{env_prefix}_API_KEY"),
        };
    }

    if hints.has_basic_auth || has_basic_path {
        return AuthFlow::BasicAuth {
            env_var: format!("{env_prefix}_BASIC_AUTH"),
        };
    }

    if hints.has_bearer_auth {
        return AuthFlow::BearerToken {
            env_var: format!("{env_prefix}_TOKEN"),
            refresh_url: refresh_path.map(|p| format!("{base}{p}")),
        };
    }

    AuthFlow::None
}

fn extract_mobile_app_hint_tokens(app_hints: &[&str]) -> Vec<String> {
    const GENERIC_TOKENS: &[&str] = &[
        "apk", "ipa", "app", "com", "org", "net", "io", "dev", "xyz", "android", "ios", "mobile",
        "release", "debug", "universal", "arm64", "v8a", "armeabi", "v7a", "x86", "signed",
        "unsigned", "cli", "bin", "zip", "bundle", "client", "main", "prod", "production",
        "staging", "beta", "alpha", "nightly", "foss", "fdroid", "google", "play",
    ];
    let mut tokens = BTreeSet::new();
    for hint in app_hints {
        for raw_tok in hint.split(|c: char| !c.is_ascii_alphanumeric()) {
            let low = raw_tok.to_ascii_lowercase();
            if low.len() >= 3
                && !low.chars().all(|c| c.is_ascii_digit())
                && !GENERIC_TOKENS.contains(&low.as_str())
            {
                tokens.insert(low);
            }
        }
    }
    tokens.into_iter().collect()
}

fn score_mobile_origin(origin: &str, hint_tokens: &[String]) -> i32 {
    let Ok(u) = url::Url::parse(origin) else {
        return 0;
    };
    let mut score = if u.scheme() == "https" { 100 } else { 0 };
    let Some(host) = u.host_str() else {
        return score;
    };
    let h = host.to_ascii_lowercase();
    let labels: Vec<&str> = h.split('.').collect();

    // Strong boost when the host matches the app/package name.
    let mut best_hint_boost = 0;
    for tok in hint_tokens {
        if labels.contains(&tok.as_str()) {
            best_hint_boost = best_hint_boost.max(60);
        } else if tok.len() >= 4 && labels.iter().any(|l| l.contains(tok.as_str())) {
            best_hint_boost = best_hint_boost.max(45);
        }
    }
    score += best_hint_boost;

    // Prefer dedicated API subdomains over generic third-party domains.
    if let Some(first) = labels.first().copied() {
        if first == "api" || first.starts_with("api-") || first.ends_with("-api") {
            score += 25;
        } else if matches!(
            first,
            "gateway" | "backend" | "rpc" | "graphql" | "sync" | "vault" | "identity" | "auth"
        ) {
            score += 12;
        }
    }

    score
}

fn extract_distinct_api_origins(endpoints: &[String], app_hints: &[&str]) -> (String, Vec<String>) {
    let mut origins = BTreeSet::new();
    for raw in endpoints {
        if is_ignored_url(raw) {
            continue;
        }
        if let Ok(u) = url::Url::parse(raw)
            && u.host_str().is_some()
            && matches!(u.scheme(), "https" | "http")
        {
            origins.insert(u.origin().ascii_serialization());
        }
    }
    let hint_tokens = extract_mobile_app_hint_tokens(app_hints);
    let mut ordered: Vec<String> = origins.into_iter().collect();
    ordered.sort_by(|a, b| {
        let sa = score_mobile_origin(a, &hint_tokens);
        let sb = score_mobile_origin(b, &hint_tokens);
        sb.cmp(&sa).then_with(|| a.cmp(b))
    });
    let mut iter = ordered.into_iter();
    let base_url = iter
        .next()
        .unwrap_or_else(|| "https://api.example.com".to_string());
    let extra_origins: Vec<String> = iter.collect();
    (base_url, extra_origins)
}

fn contains_path_whitespace(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\t' | b' '))
}

fn normalize_apk_endpoint_path(raw: &str) -> Option<String> {
    if contains_path_whitespace(raw) {
        return None;
    }
    let path_raw = if raw.starts_with("http://") || raw.starts_with("https://") {
        if is_ignored_url(raw) {
            return None;
        }
        let u = url::Url::parse(raw).ok()?;
        let p = u.path();
        if p.is_empty() || p == "/" {
            return None;
        }
        p.replace("%7B", "{")
            .replace("%7b", "{")
            .replace("%7D", "}")
            .replace("%7d", "}")
    } else if raw.starts_with('/') {
        raw.split(['?', '#']).next()?.to_string()
    } else {
        return None;
    };
    if contains_path_whitespace(&path_raw) {
        return None;
    }

    let mut segs = Vec::new();
    for seg in path_raw.split('/').filter(|s| !s.is_empty()) {
        if let Some(param) = seg.strip_prefix(':')
            && !param.is_empty()
            && param
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            segs.push(format!("{{{param}}}"));
        } else {
            let cleaned = normalize_template_braces(seg)?;
            segs.push(cleaned);
        }
    }
    if segs.is_empty() {
        return None;
    }
    let normalized = format!("/{}", segs.join("/"));
    if is_non_api_static_path(&normalized) {
        return None;
    }
    Some(normalized)
}

/// Converts `${param}` placeholders to `{param}` and rejects unbalanced or empty `{}` braces.
fn normalize_template_braces(seg: &str) -> Option<String> {
    if !seg.contains('{') && !seg.contains('}') {
        return Some(seg.to_string());
    }
    let bytes = seg.as_bytes();
    let mut out = String::with_capacity(seg.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            i += 1; // strip leading '$' so `${name}` becomes `{name}`
            continue;
        }
        if bytes[i] == b'{' {
            let start = i + 1;
            let rel_close = seg[start..].find('}')?;
            let inner = &seg[start..start + rel_close];
            if inner.is_empty()
                || !inner
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return None;
            }
            out.push('{');
            out.push_str(inner);
            out.push('}');
            i = start + rel_close + 1;
        } else if bytes[i] == b'}' {
            return None;
        } else {
            let ch = seg[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Some(out)
}

fn sanitize_command_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "root".to_string()
    } else {
        trimmed
    }
}

fn unique_apk_command_path(
    method: &str,
    path_template: &str,
    seen_commands: &mut BTreeSet<String>,
) -> String {
    let base = derive_command_path(method, path_template);
    let (raw_res, verb) = base.split_once(' ').unwrap_or((base.as_str(), "call"));
    let sanitized_res = sanitize_command_token(raw_res);
    let resource = if matches!(
        sanitized_res.as_str(),
        "schema" | "doctor" | "completions" | "mcp-serve" | "auth"
    ) {
        format!("api-{sanitized_res}")
    } else {
        sanitized_res
    };
    let verb_clean = sanitize_command_token(verb);

    let candidate = format!("{resource} {verb_clean}");
    if seen_commands.insert(candidate.clone()) {
        return candidate;
    }

    let mut suffix = 2usize;
    loop {
        let next = format!("{resource}-{suffix} {verb_clean}");
        if seen_commands.insert(next.clone()) {
            return next;
        }
        suffix += 1;
    }
}

fn is_reserved_global_flag(flag_name: &str) -> bool {
    matches!(
        flag_name,
        "output" | "json" | "quiet" | "no-input" | "read-only" | "max-bytes" | "help" | "version"
    )
}

fn extract_path_params(path_template: &str) -> Vec<ParamSpec> {
    let mut params = Vec::new();
    let mut seen_flags = BTreeSet::new();
    let mut rest = path_template;
    while let Some(open) = rest.find('{') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            break;
        };
        let inner = &after_open[..close];
        rest = &after_open[close + 1..];
        if inner.is_empty()
            || !inner
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            continue;
        }
        let clean = sanitize_command_token(inner);
        let flag_name = if is_reserved_global_flag(&clean) {
            format!("param-{clean}")
        } else {
            clean
        };
        let cli_flag = format!("--{flag_name}");
        if seen_flags.insert(cli_flag.clone()) {
            params.push(ParamSpec {
                default: None,
                name: inner.to_string(),
                cli_flag,
                location: ParamLocation::Path,
                param_type: "string".to_string(),
                required: true,
                description: Some(format!("Path parameter '{inner}'")),
            });
        }
    }
    params
}

/// Maximum number of bytes scanned from an iOS Mach-O executable (128 MiB).
const MAX_MACHO_SCAN_BYTES: usize = MAX_PRIMARY_BINARY_ENTRY_BYTES;

/// Extracts the path relative to the top-level `.app/` bundle directory for both
/// `Payload/<App>.app/<rel>` and root-level `<App>.app/<rel>` IPA layouts.
fn ios_app_relative_path(lower_name: &str) -> Option<&str> {
    let after_payload = lower_name.strip_prefix("payload/").unwrap_or(lower_name);
    let (app_dir, rel) = after_payload.split_once(".app/")?;
    if app_dir.is_empty() || app_dir.contains('/') {
        return None;
    }
    Some(rel)
}

fn is_ios_app_executable_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(rel) = ios_app_relative_path(&lower) else {
        return false;
    };
    if rel.is_empty() || rel.contains('/') || rel.contains('.') {
        return false;
    }
    !matches!(rel, "pkginfo" | "coderesources")
}

fn is_ios_flutter_app_framework_entry(lower_name: &str) -> bool {
    ios_app_relative_path(lower_name) == Some("frameworks/app.framework/app")
}

fn is_ios_react_native_bundle_entry(lower_name: &str) -> bool {
    ios_app_relative_path(lower_name)
        .is_some_and(|rel| rel == "main.jsbundle" || rel.ends_with("/main.jsbundle"))
}

fn is_macho_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    matches!(
        magic,
        0xfeed_face
            | 0xcefa_edfe
            | 0xfeed_facf
            | 0xcffa_edfe
            | 0xcafe_babe
            | 0xbeba_feca
            | 0xcafe_babf
            | 0xbfba_feca
    )
}

/// Scans a Mach-O executable (bounded to `MAX_MACHO_SCAN_BYTES`) for contiguous printable
/// ASCII/UTF-8 strings containing API URLs, REST paths, gRPC methods, or concatenated routes
/// using strict host/noise filters.
fn extract_macho_api_endpoints_inner(
    bytes: &[u8],
    filter_dart_noise: bool,
    out: &mut BTreeSet<String>,
    auth_hints: &mut MobileAuthHints,
) {
    if !is_macho_magic(bytes) {
        return;
    }
    let bounded = &bytes[..bytes.len().min(MAX_MACHO_SCAN_BYTES)];
    scan_native_binary_ascii_endpoints(bounded, filter_dart_noise, out, auth_hints);
    // Also scan UTF-16LE string literals (used by Kotlin/Native KMP iOS binaries such as Spotube).
    let utf16_bounded = &bounded[..bounded.len().min(32 * 1024 * 1024)];
    scan_utf16le_ascii_endpoints(utf16_bounded, out, auth_hints);
}

/// Inspects raw iOS IPA bytes (ZIP archive) under `AuthorizedDeep` policy.
///
/// Supports both `Payload/*.app/` and root-level `*.app/` layouts. Decompresses STORED and
/// DEFLATE `Info.plist` (XML and `bplist00`), text/JS resources, React Native `main.jsbundle`
/// (Hermes HBC or plain JS), Flutter `Frameworks/App.framework/App` (Mach-O Dart AOT), and
/// the main Mach-O executable (bounded at 128 MiB) for API URLs and REST/gRPC paths.
pub fn inspect_ios_ipa_bytes(
    source_name: &str,
    ipa_bytes: &[u8],
    policy: PolicyMode,
) -> Result<IosBundleReport, ToolError> {
    inspect_ios_ipa_with_hints(source_name, ipa_bytes, policy).map(|(report, _)| report)
}

fn inspect_ios_ipa_with_hints(
    source_name: &str,
    ipa_bytes: &[u8],
    policy: PolicyMode,
) -> Result<(IosBundleReport, MobileAuthHints), ToolError> {
    enforce_policy("ios-bundle", policy)?;

    let zip_entries = parse_zip_entries_with_options(
        source_name,
        ipa_bytes,
        |name| {
            let lower = name.to_ascii_lowercase();
            if is_noise_apk_entry(&lower) {
                return false;
            }
            lower.ends_with(".plist")
                || is_scannable_text_entry(&lower)
                || is_ios_app_executable_entry(name)
                || is_ios_flutter_app_framework_entry(&lower)
                || is_ios_react_native_bundle_entry(&lower)
        },
        |name| {
            let lower = name.to_ascii_lowercase();
            is_ios_app_executable_entry(name)
                || is_ios_flutter_app_framework_entry(&lower)
                || is_ios_react_native_bundle_entry(&lower)
        },
    )?;
    let mut entries = Vec::with_capacity(zip_entries.len());
    let mut bundle_id: Option<String> = None;
    let mut url_schemes = BTreeSet::new();
    let mut ats_domains = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut auth_hints = MobileAuthHints::default();

    for entry in &zip_entries {
        entries.push(entry.name.clone());
        let lower = entry.name.to_ascii_lowercase();

        if let Some(payload) = entry.data.as_deref() {
            if is_ios_flutter_app_framework_entry(&lower) && is_macho_magic(payload) {
                extract_macho_api_endpoints_inner(payload, true, &mut endpoints, &mut auth_hints);
            } else if is_ios_app_executable_entry(&entry.name) && is_macho_magic(payload) {
                extract_macho_api_endpoints_inner(payload, false, &mut endpoints, &mut auth_hints);
            } else if is_ios_react_native_bundle_entry(&lower) {
                extract_react_native_bundle_endpoints(payload, &mut endpoints, &mut auth_hints);
            } else if lower == "info.plist"
                || ios_app_relative_path(&lower) == Some("info.plist")
                || lower.ends_with(".app/info.plist")
            {
                if payload.starts_with(b"bplist00") {
                    if let Ok(strings) = parse_bplist00_strings(payload) {
                        for s in &strings {
                            collect_urls_from_text(s, &mut endpoints);
                            record_auth_hints_from_string(s, &mut auth_hints);
                        }
                        extract_bplist00_info_metadata(
                            payload,
                            &strings,
                            &mut bundle_id,
                            &mut url_schemes,
                            &mut ats_domains,
                        );
                    }
                } else if let Ok(plist_xml) = std::str::from_utf8(payload) {
                    if bundle_id.is_none() {
                        bundle_id = extract_plist_string_for_key(plist_xml, "CFBundleIdentifier");
                    }
                    for scheme in extract_plist_string_array_for_key(plist_xml, "CFBundleURLSchemes")
                    {
                        url_schemes.insert(scheme);
                    }
                    for domain in extract_plist_dict_keys_for_key(plist_xml, "NSExceptionDomains") {
                        ats_domains.insert(domain);
                    }
                    collect_urls_from_text(plist_xml, &mut endpoints);
                    record_auth_hints_from_text(plist_xml, &mut auth_hints);
                }
            } else if lower.ends_with(".plist") && payload.starts_with(b"bplist00") {
                if let Ok(strings) = parse_bplist00_strings(payload) {
                    for s in &strings {
                        collect_urls_from_text(s, &mut endpoints);
                        record_auth_hints_from_string(s, &mut auth_hints);
                    }
                }
            } else if is_scannable_text_entry(&lower) || lower.ends_with(".plist") {
                let text = String::from_utf8_lossy(payload);
                record_auth_hints_from_text(&text, &mut auth_hints);
                if lower.ends_with(".js") || lower.ends_with(".mjs") {
                    collect_endpoints_from_text(&text, &mut endpoints);
                    extract_atproto_xrpc_from_text(&text, &mut endpoints);
                } else {
                    collect_urls_from_text(&text, &mut endpoints);
                }
            }
        }
    }

    Ok((
        IosBundleReport {
            entries,
            bundle_id,
            url_schemes: url_schemes.into_iter().collect(),
            ats_domains: ats_domains.into_iter().collect(),
            endpoints: endpoints.into_iter().collect(),
        },
        auth_hints,
    ))
}

/// Synthesizes a deterministic [`TargetSpec`] and [`EvidenceLedger`] from raw iOS IPA bytes.
///
/// Strictly enforces `AuthorizedDeep` policy (refusing `CleanRoom` with [`ErrorKind::PolicyDenied`])
/// and guarantees unique, collision-free `clispec` v0.3 command paths scoring 100/100.
pub fn synthesize_from_ipa_bytes(
    cli_name: &str,
    source_name: &str,
    ipa_bytes: &[u8],
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let (report, auth_hints) = inspect_ios_ipa_with_hints(source_name, ipa_bytes, policy)?;

    let mut origin_candidates = report.endpoints.clone();
    for domain in &report.ats_domains {
        let lower_dom = domain.trim().to_ascii_lowercase();
        if is_valid_api_host(&lower_dom) {
            let candidate = format!("https://{lower_dom}");
            if !is_ignored_url(&candidate) {
                origin_candidates.push(candidate);
            }
        }
    }

    if report.endpoints.is_empty() && origin_candidates.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("no API endpoints or ATS domains discovered in IPA '{source_name}'"),
        )
        .with_hint(
            "Verify the IPA contains Info.plist or a Mach-O executable with API endpoints, or supply an authorized HAR capture",
        ));
    }

    let (base_url, extra_origins) = extract_distinct_api_origins(
        &origin_candidates,
        &[
            cli_name,
            source_name,
            report.bundle_id.as_deref().unwrap_or(""),
        ],
    );

    let mut path_templates = BTreeSet::new();
    for raw in &report.endpoints {
        if let Some(norm) = normalize_apk_endpoint_path(raw) {
            path_templates.insert(norm);
        }
    }
    if path_templates.is_empty() {
        path_templates.insert("/".to_string());
    }

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::with_capacity(path_templates.len());
    let mut seen_commands: BTreeSet<String> = [
        "schema".to_string(),
        "doctor".to_string(),
        "completions".to_string(),
        "auth status".to_string(),
    ]
    .into_iter()
    .collect();

    let auth = infer_mobile_auth_flow(cli_name, &base_url, &path_templates, &auth_hints);

    for path_template in path_templates {
        let (method, effects, destructive) = infer_mobile_http_method(&path_template);
        let command_path = unique_apk_command_path(method, &path_template, &mut seen_commands);
        let params = extract_path_params(&path_template);

        let rec = EvidenceRecord::new(
            SourceKind::IpaPlist,
            format!("{source_name}#{method}:{path_template}"),
            format!("{method} {path_template} -> {command_path}"),
            Confidence::Medium,
            serde_json::json!({
                "method": method,
                "path_template": path_template,
                "command_path": command_path,
                "source": "static_ipa",
                "bundle_id": report.bundle_id,
            }),
        );
        let ev_id = ledger.insert(rec);

        endpoints.push(EndpointSpec {
            command_path: command_path.clone(),
            description: format!("{} {}", describe_verb(&command_path), path_template),
            method: method.to_string(),
            path_template,
            effects,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            destructive,
            idempotency_header: None,
            static_headers: Vec::new(),
            params,
            output_fields: Vec::new(),
            media_type: None,
            evidence_ids: vec![ev_id],
        });
    }

    let mut unknowns = vec![ResidualUnknown {
        id: "unk_ipa_wire_capture".to_string(),
        kind: "runtime_wire_capture".to_string(),
        question: "Static iOS IPA endpoints require an authorized runtime capture to verify live wire headers, auth flows, and response schemas.".to_string(),
        suggested_action: "Record an authorized iOS Simulator dev-CA proxy or HAR capture against a debug build (never bypass SSL pinning or App Attest).".to_string(),
        resolved: false,
    }];
    if !report.ats_domains.is_empty() {
        unknowns.push(ResidualUnknown {
            id: "unk_ipa_ats_domains".to_string(),
            kind: "ats_exception_domains".to_string(),
            question: format!(
                "Info.plist declares {} App Transport Security exception domain(s); verify TLS requirements.",
                report.ats_domains.len()
            ),
            suggested_action: "Use an authorized debug/staging build or official API credentials; do not bypass SSL pinning.".to_string(),
            resolved: false,
        });
    }

    let description = match &report.bundle_id {
        Some(bid) => format!("Static iOS IPA CLI ({bid}) synthesized for {base_url}"),
        None => format!("Static iOS IPA CLI synthesized for {base_url}"),
    };

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description,
            kind: TargetKind::Ios,
            policy,
            base_url,
            extra_origins,
            auth,
            auth_alternatives: Vec::new(),
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
}

/// Parses a ZIP archive's EOCD (including ZIP64), Central Directory, and Local File Headers
/// in pure Rust.
///
/// STORED (method 0) entries yield a zero-copy borrowed slice; DEFLATE (method 8) entries are
/// decompressed with a strict 16 MiB per-entry cap (`MAX_DECOMPRESSED_ENTRY_BYTES`).
/// Uses Central Directory sizes so entries written with bit 3 data descriptors work cleanly.
#[cfg(test)]
fn parse_zip_entries<'a>(source_name: &str, bytes: &'a [u8]) -> Result<Vec<ZipEntry<'a>>, ToolError> {
    parse_zip_entries_filtered(source_name, bytes, |_| true)
}

fn parse_zip_entries_filtered<'a>(
    source_name: &str,
    bytes: &'a [u8],
    should_extract: impl Fn(&str) -> bool,
) -> Result<Vec<ZipEntry<'a>>, ToolError> {
    parse_zip_entries_with_options(source_name, bytes, should_extract, |_| false)
}

fn parse_zip_entries_with_options<'a>(
    source_name: &str,
    bytes: &'a [u8],
    should_extract: impl Fn(&str) -> bool,
    allow_prefix_cap: impl Fn(&str) -> bool,
) -> Result<Vec<ZipEntry<'a>>, ToolError> {
    if bytes.len() < 22 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is too small to be a valid ZIP archive"),
        ));
    }

    // Search backwards for End of Central Directory (EOCD) signature within the last 64 KiB + 22 bytes.
    let min_eocd_pos = bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    let mut pos = bytes.len() - 22;
    loop {
        if read_u32_le(bytes, pos) == Some(SIG_EOCD) {
            eocd_pos = Some(pos);
            break;
        }
        if pos == min_eocd_pos {
            break;
        }
        pos -= 1;
    }

    let eocd = eocd_pos.ok_or_else(|| {
        ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' is not a valid ZIP archive (missing EOCD signature)"),
        )
    })?;

    let mut entry_count = u64::from(read_u16_le(bytes, eocd + 10).unwrap_or(0));
    let mut cd_size = u64::from(read_u32_le(bytes, eocd + 12).unwrap_or(0));
    let mut cd_offset = u64::from(read_u32_le(bytes, eocd + 16).unwrap_or(0));

    // Resolve ZIP64 EOCD when standard EOCD fields hold sentinel 0xFFFF / 0xFFFF_FFFF values.
    if (entry_count == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF)
        && eocd >= 20
        && read_u32_le(bytes, eocd - 20) == Some(SIG_ZIP64_EOCD_LOCATOR)
        && let Some(z64_off_u64) = read_u64_le(bytes, eocd - 12)
        && let Ok(z64_off) = usize::try_from(z64_off_u64)
        && read_u32_le(bytes, z64_off) == Some(SIG_ZIP64_EOCD)
    {
        if entry_count == 0xFFFF
            && let Some(v) = read_u64_le(bytes, z64_off + 32)
        {
            entry_count = v;
        }
        if cd_size == 0xFFFF_FFFF
            && let Some(v) = read_u64_le(bytes, z64_off + 40)
        {
            cd_size = v;
        }
        if cd_offset == 0xFFFF_FFFF
            && let Some(v) = read_u64_le(bytes, z64_off + 48)
        {
            cd_offset = v;
        }
    }

    let cd_offset = usize::try_from(cd_offset).map_err(|_| {
        ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' has out-of-range ZIP central directory offset"),
        )
    })?;
    let cd_size = usize::try_from(cd_size).map_err(|_| {
        ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' has out-of-range ZIP central directory size"),
        )
    })?;

    let cd_end = cd_offset.saturating_add(cd_size);
    if cd_end > bytes.len() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("'{source_name}' has truncated ZIP central directory"),
        ));
    }

    // Bound entry_count by the minimum Central Directory entry size (46 bytes) to prevent OOM.
    let max_possible_entries = cd_size / 46;
    let safe_entry_count = usize::try_from(entry_count)
        .unwrap_or(max_possible_entries)
        .min(max_possible_entries);

    let mut entries = Vec::with_capacity(safe_entry_count);
    let mut deflate_jobs: Vec<(usize, &'a [u8], bool)> = Vec::new();
    let mut total_deflate_bytes = 0usize;
    let mut cursor = cd_offset;

    for _ in 0..safe_entry_count {
        if cursor + 46 > cd_end || read_u32_le(bytes, cursor) != Some(SIG_CD_HEADER) {
            break;
        }
        let method = read_u16_le(bytes, cursor + 10).unwrap_or(0);
        let mut compressed_size = u64::from(read_u32_le(bytes, cursor + 20).unwrap_or(0));
        let mut uncompressed_size = u64::from(read_u32_le(bytes, cursor + 24).unwrap_or(0));
        let name_len = usize::from(read_u16_le(bytes, cursor + 28).unwrap_or(0));
        let extra_len = usize::from(read_u16_le(bytes, cursor + 30).unwrap_or(0));
        let comment_len = usize::from(read_u16_le(bytes, cursor + 32).unwrap_or(0));
        let mut local_offset = u64::from(read_u32_le(bytes, cursor + 42).unwrap_or(0));

        let name_start = cursor + 46;
        let name_end = name_start.saturating_add(name_len);
        if name_end > cd_end {
            break;
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();

        let extra_end = name_end.saturating_add(extra_len);
        if extra_end <= cd_end
            && (uncompressed_size == 0xFFFF_FFFF
                || compressed_size == 0xFFFF_FFFF
                || local_offset == 0xFFFF_FFFF)
        {
            apply_zip64_extra(
                &bytes[name_end..extra_end],
                &mut uncompressed_size,
                &mut compressed_size,
                &mut local_offset,
            );
        }

        let entry_idx = entries.len();
        let data = if should_extract(&name)
            && let (Ok(loc), Ok(comp), Ok(uncomp)) = (
                usize::try_from(local_offset),
                usize::try_from(compressed_size),
                usize::try_from(uncompressed_size),
            ) {
            let prefix_cap = allow_prefix_cap(&name);
            match method {
                0 => {
                    let stored_size = if comp > 0 { comp } else { uncomp };
                    extract_local_raw_slice(bytes, loc, stored_size).map(|slice| {
                        if prefix_cap && slice.len() > MAX_PRIMARY_BINARY_ENTRY_BYTES {
                            Cow::Borrowed(&slice[..MAX_PRIMARY_BINARY_ENTRY_BYTES])
                        } else {
                            Cow::Borrowed(slice)
                        }
                    })
                }
                8 => {
                    if let Some(raw) = extract_local_raw_slice(bytes, loc, comp) {
                        total_deflate_bytes = total_deflate_bytes.saturating_add(raw.len());
                        deflate_jobs.push((entry_idx, raw, prefix_cap));
                    }
                    None
                }
                _ => None,
            }
        } else {
            None
        };

        entries.push(ZipEntry {
            name,
            compression_method: method,
            data,
        });

        cursor = extra_end.saturating_add(comment_len);
    }

    let avail = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get);
    if deflate_jobs.len() >= 2 && total_deflate_bytes >= 32 * 1024 && avail >= 2 {
        let num_threads = avail.min(deflate_jobs.len());
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let jobs_ref = deflate_jobs.as_slice();
        let inflated: Vec<(usize, Option<Vec<u8>>)> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(num_threads - 1);
            for _ in 1..num_threads {
                let next_ref = &next_idx;
                handles.push(scope.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let i = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&(entry_idx, raw, prefix_cap)) = jobs_ref.get(i) else {
                            break;
                        };
                        let out = if prefix_cap {
                            inflate_entry_prefix(raw, MAX_PRIMARY_BINARY_ENTRY_BYTES)
                        } else {
                            inflate_entry_bounded(raw)
                        };
                        local.push((entry_idx, out));
                    }
                    local
                }));
            }

            let mut all = Vec::with_capacity(jobs_ref.len());
            loop {
                let i = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&(entry_idx, raw, prefix_cap)) = jobs_ref.get(i) else {
                    break;
                };
                let out = if prefix_cap {
                    inflate_entry_prefix(raw, MAX_PRIMARY_BINARY_ENTRY_BYTES)
                } else {
                    inflate_entry_bounded(raw)
                };
                all.push((entry_idx, out));
            }

            for handle in handles {
                if let Ok(local) = handle.join() {
                    all.extend(local);
                }
            }
            all
        });
        for (entry_idx, out) in inflated {
            if let Some(entry) = entries.get_mut(entry_idx) {
                entry.data = out.map(Cow::Owned);
            }
        }
    } else {
        for (entry_idx, raw, prefix_cap) in deflate_jobs {
            let out = if prefix_cap {
                inflate_entry_prefix(raw, MAX_PRIMARY_BINARY_ENTRY_BYTES)
            } else {
                inflate_entry_bounded(raw)
            };
            if let Some(entry) = entries.get_mut(entry_idx) {
                entry.data = out.map(Cow::Owned);
            }
        }
    }

    let _has_compressed = entries.iter().any(|e| e.compression_method != 0);

    Ok(entries)
}

fn apply_zip64_extra(extra: &[u8], uncomp: &mut u64, comp: &mut u64, local_off: &mut u64) {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = read_u16_le(extra, pos).unwrap_or(0);
        let data_size = usize::from(read_u16_le(extra, pos + 2).unwrap_or(0));
        let field_start = pos + 4;
        let field_end = field_start.saturating_add(data_size);
        if field_end > extra.len() {
            break;
        }
        if header_id == 0x0001 {
            let mut cur = field_start;
            if *uncomp == 0xFFFF_FFFF
                && cur + 8 <= field_end
                && let Some(v) = read_u64_le(extra, cur)
            {
                *uncomp = v;
                cur += 8;
            }
            if *comp == 0xFFFF_FFFF
                && cur + 8 <= field_end
                && let Some(v) = read_u64_le(extra, cur)
            {
                *comp = v;
                cur += 8;
            }
            if *local_off == 0xFFFF_FFFF
                && cur + 8 <= field_end
                && let Some(v) = read_u64_le(extra, cur)
            {
                *local_off = v;
            }
            break;
        }
        pos = field_end;
    }
}

fn extract_local_raw_slice(bytes: &[u8], local_offset: usize, size: usize) -> Option<&[u8]> {
    if local_offset.checked_add(30)? > bytes.len()
        || read_u32_le(bytes, local_offset) != Some(SIG_LOCAL_HEADER)
    {
        return None;
    }
    let name_len = usize::from(read_u16_le(bytes, local_offset + 26)?);
    let extra_len = usize::from(read_u16_le(bytes, local_offset + 28)?);
    let data_start = local_offset
        .checked_add(30)?
        .checked_add(name_len)?
        .checked_add(extra_len)?;
    let data_end = data_start.checked_add(size)?;
    bytes.get(data_start..data_end)
}

fn inflate_entry_bounded(compressed: &[u8]) -> Option<Vec<u8>> {
    let decoder = DeflateDecoder::new(compressed);
    let cap = (MAX_DECOMPRESSED_ENTRY_BYTES as u64).saturating_add(1);
    let mut limited = decoder.take(cap);
    let mut buf = Vec::new();
    if limited.read_to_end(&mut buf).is_err() {
        return None;
    }
    if buf.len() > MAX_DECOMPRESSED_ENTRY_BYTES {
        return None;
    }
    Some(buf)
}

fn inflate_entry_prefix(compressed: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let decoder = DeflateDecoder::new(compressed);
    let mut limited = decoder.take(max_bytes as u64);
    let mut buf = Vec::new();
    let res = limited.read_to_end(&mut buf);
    if buf.is_empty() && res.is_err() {
        return None;
    }
    Some(buf)
}

fn is_binary_axml(bytes: &[u8]) -> bool {
    // Android ResXMLTree header starts with type = 0x0003 (RES_XML_TYPE), header_size = 0x0008.
    read_u16_le(bytes, 0) == Some(0x0003) && read_u16_le(bytes, 2) == Some(0x0008)
}

fn is_android_arsc(bytes: &[u8]) -> bool {
    // Android ResTable header starts with type = 0x0002 (RES_TABLE_TYPE), header_size >= 0x000c.
    read_u16_le(bytes, 0) == Some(0x0002)
        && read_u16_le(bytes, 2).is_some_and(|hdr| hdr >= 0x000c)
}

/// Extracts strings from an Android binary AXML (`0x0003`) or `resources.arsc` (`0x0002`)
/// `ResStringPool` chunk (`0x0001`), supporting both UTF-8 (`0x0100`) and UTF-16LE encodings.
fn extract_axml_strings(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut offset = usize::from(read_u16_le(bytes, 2).unwrap_or(8)).max(8);

    while offset + 8 <= bytes.len() {
        let chunk_type = read_u16_le(bytes, offset).unwrap_or(0);
        let chunk_size = read_u32_le(bytes, offset + 4).unwrap_or(0) as usize;
        if chunk_size < 8 || offset + chunk_size > bytes.len() {
            break;
        }
        if chunk_type == 0x0001 && chunk_size >= 28 {
            // RES_STRING_POOL_TYPE
            let string_count = read_u32_le(bytes, offset + 8).unwrap_or(0) as usize;
            let flags = read_u32_le(bytes, offset + 16).unwrap_or(0);
            let strings_start = read_u32_le(bytes, offset + 20).unwrap_or(0) as usize;
            let is_utf8 = (flags & 0x0100) != 0;

            let offsets_base = offset + 28;
            let pool_base = offset + strings_start;
            let chunk_end = offset + chunk_size;

            for idx in 0..string_count {
                let Some(rel) = read_u32_le(bytes, offsets_base + idx * 4) else {
                    break;
                };
                let str_pos = pool_base + (rel as usize);
                if str_pos >= chunk_end {
                    continue;
                }
                if is_utf8 {
                    if let Some(s) = decode_axml_utf8(&bytes[str_pos..chunk_end]) {
                        out.push(s);
                    }
                } else if let Some(s) = decode_axml_utf16(&bytes[str_pos..chunk_end]) {
                    out.push(s);
                }
            }
            break;
        }
        offset += chunk_size;
    }

    out
}

fn decode_axml_utf8(slice: &[u8]) -> Option<String> {
    // First length = UTF-16 char count (1 or 2 bytes), second length = UTF-8 byte count (1 or 2 bytes)
    let mut i = 0;
    if *slice.get(i)? & 0x80 != 0 {
        i += 2;
    } else {
        i += 1;
    }
    let first = *slice.get(i)?;
    let byte_len = if first & 0x80 != 0 {
        let second = *slice.get(i + 1)?;
        i += 2;
        (((first & 0x7f) as usize) << 8) | (second as usize)
    } else {
        i += 1;
        first as usize
    };
    let raw = slice.get(i..i + byte_len)?;
    Some(String::from_utf8_lossy(raw).into_owned())
}

fn decode_axml_utf16(slice: &[u8]) -> Option<String> {
    let first = read_u16_le(slice, 0)?;
    let (char_len, start): (usize, usize) = if first & 0x8000 != 0 {
        let second = read_u16_le(slice, 2)?;
        ((((first & 0x7fff) as usize) << 16) | (second as usize), 4)
    } else {
        (first as usize, 2)
    };
    let byte_end = start.checked_add(char_len.checked_mul(2)?)?;
    let raw = slice.get(start..byte_end)?;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn is_dex_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 112
        && &bytes[0..4] == b"dex\n"
        && bytes[7] == 0
        && matches!(
            &bytes[4..7],
            b"035" | b"036" | b"037" | b"038" | b"039" | b"040" | b"041"
        )
}

/// Extracts all string-pool entries from a Dalvik DEX (`dex\n035\0`..`dex\n041\0`) file
/// in pure safe Rust.
///
/// Reads `string_ids_size` (offset 56) and `string_ids_off` (offset 60), capping counts
/// and per-string lengths safely to prevent OOM on malformed inputs.
pub fn extract_dex_strings(dex_bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for_each_dex_string(dex_bytes, |s| out.push(s.into_owned()));
    out
}

/// Streams all string-pool entries from a Dalvik DEX file without allocating a `Vec<String>`,
/// yielding `Cow::Borrowed` for valid UTF-8 entries (the common case) and using SIMD `memchr`
/// to locate NUL terminators.
fn for_each_dex_string<'a, F>(dex_bytes: &'a [u8], mut f: F)
where
    F: FnMut(Cow<'a, str>),
{
    if !is_dex_magic(dex_bytes) {
        return;
    }

    let Some(string_ids_size) = read_u32_le(dex_bytes, 56).map(|v| v as usize) else {
        return;
    };
    let Some(string_ids_off) = read_u32_le(dex_bytes, 60).map(|v| v as usize) else {
        return;
    };

    if string_ids_size == 0 || string_ids_off >= dex_bytes.len() {
        return;
    }

    let max_in_bounds = dex_bytes.len().saturating_sub(string_ids_off) / 4;
    let count = string_ids_size.min(MAX_DEX_STRING_IDS).min(max_in_bounds);

    for idx in 0..count {
        let Some(item_off) = string_ids_off.checked_add(idx.saturating_mul(4)) else {
            break;
        };
        let Some(data_off) = read_u32_le(dex_bytes, item_off).map(|v| v as usize) else {
            break;
        };
        if let Some(decoded) = decode_dex_string_cow(dex_bytes, data_off) {
            f(decoded);
        }
    }
}

fn decode_dex_string_cow(dex_bytes: &[u8], data_off: usize) -> Option<Cow<'_, str>> {
    if data_off >= dex_bytes.len() {
        return None;
    }

    // Skip ULEB128-encoded UTF-16 code unit count (at most 5 bytes per DEX spec).
    let mut pos = data_off;
    let mut shift = 0u32;
    loop {
        let b = *dex_bytes.get(pos)?;
        pos += 1;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift >= 35 {
            return None;
        }
    }

    let remaining = dex_bytes.get(pos..)?;
    let scan_len = remaining.len().min(MAX_DEX_STRING_BYTES);
    let nul_rel = memchr::memchr(0, &remaining[..scan_len])?;
    let raw = &remaining[..nul_rel];

    if let Ok(s) = std::str::from_utf8(raw) {
        Some(Cow::Borrowed(s))
    } else {
        Some(Cow::Owned(decode_mutf8(raw)))
    }
}

/// Decodes Dalvik Modified UTF-8 (MUTF-8) into a Rust `String` without `unsafe`.
///
/// Handles MUTF-8 2-byte NUL (`0xC0 0x80`) and CESU-8 surrogate pairs encoded as
/// consecutive 3-byte sequences, falling back to lossy UTF-8 for invalid bytes.
fn decode_mutf8(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            units.push(u16::from(b0));
            i += 1;
        } else if (b0 & 0xE0) == 0xC0 && i + 1 < bytes.len() {
            let b1 = bytes[i + 1];
            if (b1 & 0xC0) == 0x80 {
                let cp = ((u16::from(b0 & 0x1F)) << 6) | u16::from(b1 & 0x3F);
                units.push(cp);
                i += 2;
            } else {
                units.push(0xFFFD);
                i += 1;
            }
        } else if (b0 & 0xF0) == 0xE0 && i + 2 < bytes.len() {
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            if (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 {
                let cp = ((u16::from(b0 & 0x0F)) << 12)
                    | ((u16::from(b1 & 0x3F)) << 6)
                    | u16::from(b2 & 0x3F);
                units.push(cp);
                i += 3;
            } else {
                units.push(0xFFFD);
                i += 1;
            }
        } else {
            units.push(0xFFFD);
            i += 1;
        }
    }
    String::from_utf16_lossy(&units)
}

fn is_flutter_libapp_entry(lower_name: &str) -> bool {
    lower_name.starts_with("lib/") && lower_name.ends_with("/libapp.so")
}

fn is_react_native_bundle_entry(lower_name: &str) -> bool {
    lower_name == "assets/index.android.bundle" || lower_name.ends_with("/index.android.bundle")
}

fn is_elf_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[0..4] == b"\x7fELF"
}

fn is_hermes_bytecode(bytes: &[u8]) -> bool {
    bytes.len() >= HERMES_BYTECODE_MAGIC.len() && bytes[..8] == HERMES_BYTECODE_MAGIC
}

/// Parses `lib/<abi>/<filename>` and returns `(<abi>, <filename>)`.
fn split_apk_lib_entry(lower_name: &str) -> Option<(&str, &str)> {
    let rest = lower_name.strip_prefix("lib/")?;
    let (abi, filename) = rest.split_once('/')?;
    if abi.is_empty() || filename.is_empty() || filename.contains('/') {
        return None;
    }
    Some((abi, filename))
}

/// Deterministically selects a single preferred ABI across all `lib/<abi>/*.so` entries,
/// preferring `arm64-v8a` -> `armeabi-v7a` -> `x86_64` -> `x86` -> lexicographically first ABI.
fn select_preferred_apk_abi(entries: &[ZipEntry<'_>]) -> Option<String> {
    let mut abis = BTreeSet::new();
    for e in entries {
        let lower = e.name.to_ascii_lowercase();
        if let Some((abi, filename)) = split_apk_lib_entry(&lower)
            && filename.ends_with(".so")
        {
            abis.insert(abi.to_string());
        }
    }
    if abis.is_empty() {
        return None;
    }
    for preferred in PREFERRED_APK_ABIS {
        if abis.contains(*preferred) {
            return Some((*preferred).to_string());
        }
    }
    abis.into_iter().next()
}

/// Known third-party runtime `.so` libraries skipped when scanning app-owned native binaries.
fn is_third_party_runtime_so(lower_basename: &str) -> bool {
    matches!(
        lower_basename,
        "libflutter.so" | "libskiasharp.so" | "libc++_shared.so"
    ) || lower_basename.starts_with("libmonosgen")
        || lower_basename.starts_with("libsqlcipher")
        || lower_basename.starts_with("libsqlite")
        || lower_basename.starts_with("libconscrypt")
        || lower_basename.starts_with("libandroidx")
        || lower_basename.starts_with("libhermes")
        || lower_basename.starts_with("libjsc")
        || lower_basename.starts_with("libreact")
        || lower_basename.starts_with("libfbjni")
}

fn is_xamarin_so_basename(lower_basename: &str) -> bool {
    lower_basename == "libassembly-store.so"
        || (lower_basename.starts_with("libassemblies") && lower_basename.ends_with(".blob.so"))
}

fn is_selected_xamarin_entry(lower_name: &str, preferred_abi: Option<&str>) -> bool {
    if lower_name == "assemblies/assemblies.blob"
        || lower_name.ends_with("/assemblies.blob")
        || (lower_name.starts_with("assemblies/") && lower_name.ends_with(".dll"))
    {
        return true;
    }
    if let Some((abi, filename)) = split_apk_lib_entry(lower_name)
        && is_xamarin_so_basename(filename)
    {
        return preferred_abi.is_none_or(|p| p == abi);
    }
    false
}

fn is_app_owned_so_entry(lower_name: &str, preferred_abi: Option<&str>) -> bool {
    let Some((abi, filename)) = split_apk_lib_entry(lower_name) else {
        return false;
    };
    if !filename.starts_with("lib") || !filename.ends_with(".so") {
        return false;
    }
    if preferred_abi.is_some_and(|p| p != abi) {
        return false;
    }
    filename != "libapp.so"
        && !is_xamarin_so_basename(filename)
        && !is_third_party_runtime_so(filename)
}

/// Deterministically selects a single Flutter `lib/<abi>/libapp.so` entry from an APK,
/// preferring `arm64-v8a` -> `armeabi-v7a` -> `x86_64` -> `x86` -> lexicographically first ABI.
fn select_preferred_flutter_libapp(entries: &[ZipEntry<'_>]) -> Option<String> {
    let mut candidates: Vec<(String, String)> = entries
        .iter()
        .filter_map(|e| {
            let lower = e.name.to_ascii_lowercase();
            if is_flutter_libapp_entry(&lower) {
                Some((lower, e.name.clone()))
            } else {
                None
            }
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }
    for preferred in FLUTTER_LIBAPP_PRIORITY {
        if let Some((_, orig)) = candidates.iter().find(|(lower, _)| lower == preferred) {
            return Some(orig.clone());
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates.into_iter().next().map(|(_, orig)| orig)
}

/// Scans a Flutter AOT ELF snapshot (`libapp.so`, bounded to `MAX_PRIMARY_BINARY_ENTRY_BYTES`)
/// for printable ASCII/UTF-8 strings containing API URLs or REST/GraphQL paths, filtering
/// Dart/Flutter SDK and package URI noise.
fn extract_flutter_libapp_endpoints(
    bytes: &[u8],
    out: &mut BTreeSet<String>,
    auth_hints: &mut MobileAuthHints,
) {
    if !is_elf_magic(bytes) {
        return;
    }
    let bounded = &bytes[..bytes.len().min(MAX_PRIMARY_BINARY_ENTRY_BYTES)];
    scan_printable_ascii_endpoints(bounded, true, out, auth_hints);
}

/// Scans an app-owned native ELF `.so` binary (Rust JNI, Go Mobile, C/C++, bounded to
/// `MAX_PRIMARY_BINARY_ENTRY_BYTES`) for API URLs, REST routes, gRPC methods
/// (`/package.Service/Method`), and non-NUL-terminated Rust `.rodata` concatenated routes.
fn extract_native_so_endpoints(
    bytes: &[u8],
    out: &mut BTreeSet<String>,
    auth_hints: &mut MobileAuthHints,
) {
    if !is_elf_magic(bytes) {
        return;
    }
    let bounded = &bytes[..bytes.len().min(MAX_PRIMARY_BINARY_ENTRY_BYTES)];
    scan_native_binary_ascii_endpoints(bounded, false, out, auth_hints);
}

/// Extracts API URLs, REST/GraphQL routes, and ATProto `/xrpc/<nsid>` endpoints from a React
/// Native bundle (`assets/index.android.bundle` or `*.app/main.jsbundle`, Hermes HBC or plain JS,
/// bounded to `MAX_PRIMARY_BINARY_ENTRY_BYTES`).
fn extract_react_native_bundle_endpoints(
    bytes: &[u8],
    out: &mut BTreeSet<String>,
    auth_hints: &mut MobileAuthHints,
) {
    let bounded = &bytes[..bytes.len().min(MAX_PRIMARY_BINARY_ENTRY_BYTES)];
    if is_hermes_bytecode(bounded) {
        let parsed = for_each_hermes_string(bounded, |s| {
            collect_endpoints_from_dex_string(&s, out);
            extract_atproto_xrpc_from_string(&s, out);
            record_auth_hints_from_string(&s, auth_hints);
        });
        if !parsed {
            scan_printable_ascii_endpoints(bounded, false, out, auth_hints);
        }
    } else {
        let text = match std::str::from_utf8(bounded) {
            Ok(s) => Cow::Borrowed(s),
            Err(_) => String::from_utf8_lossy(bounded),
        };
        collect_endpoints_from_text(&text, out);
        extract_atproto_xrpc_from_text(&text, out);
        record_auth_hints_from_text(&text, auth_hints);
    }
}

/// Extracts API URLs and REST paths from Xamarin / .NET MAUI / .NET Android assembly stores
/// (`assemblies.blob` with `XABA` header, ELF-wrapped `libassemblies*.blob.so` /
/// `libassembly-store.so`, and loose `assemblies/*.dll`), supporting uncompressed PE/CLI
/// `#Strings` (UTF-8), `#US` (UTF-16LE), and LZ4-compressed `XALZ` assembly entries.
fn extract_xamarin_assembly_endpoints(
    bytes: &[u8],
    out: &mut BTreeSet<String>,
    auth_hints: &mut MobileAuthHints,
) {
    let bounded = &bytes[..bytes.len().min(MAX_PRIMARY_BINARY_ENTRY_BYTES)];
    if bounded.starts_with(b"XABA") {
        extract_xaba_store_endpoints(bounded, out, auth_hints);
    } else if is_elf_magic(bounded) {
        if let Some(xaba_off) = memchr::memmem::find(bounded, b"XABA") {
            extract_xaba_store_endpoints(&bounded[xaba_off..], out, auth_hints);
        } else {
            scan_dotnet_assembly_bytes(bounded, out, auth_hints);
        }
    } else if bounded.starts_with(b"XALZ") {
        if let Some(decompressed) = decode_xalz_assembly(bounded) {
            scan_dotnet_assembly_bytes(&decompressed, out, auth_hints);
        }
    } else {
        scan_dotnet_assembly_bytes(bounded, out, auth_hints);
    }
}

fn extract_xaba_store_endpoints(
    xaba: &[u8],
    out: &mut BTreeSet<String>,
    auth_hints: &mut MobileAuthHints,
) {
    let mut parsed_any = false;
    if xaba.len() >= 20 && &xaba[0..4] == b"XABA" {
        let local_count = read_u32_le(xaba, 8).unwrap_or(0) as usize;
        let max_entries = xaba.len().saturating_sub(20) / 24;
        let entry_count = local_count.min(max_entries).min(4096);
        let mut total_decompressed = 0usize;

        for idx in 0..entry_count {
            let desc_off = 20 + idx * 24;
            let Some(data_off) = read_u32_le(xaba, desc_off).map(|v| v as usize) else {
                break;
            };
            let Some(data_size) = read_u32_le(xaba, desc_off + 4).map(|v| v as usize) else {
                break;
            };
            let Some(data_end) = data_off.checked_add(data_size) else {
                continue;
            };
            if data_size < 4 || data_end > xaba.len() {
                continue;
            }
            let slice = &xaba[data_off..data_end];
            if slice.starts_with(b"XALZ") {
                if total_decompressed >= MAX_PRIMARY_BINARY_ENTRY_BYTES {
                    continue;
                }
                if let Some(decompressed) = decode_xalz_assembly(slice) {
                    total_decompressed = total_decompressed.saturating_add(decompressed.len());
                    scan_dotnet_assembly_bytes(&decompressed, out, auth_hints);
                    parsed_any = true;
                }
            } else if slice.starts_with(b"MZ") {
                scan_dotnet_assembly_bytes(slice, out, auth_hints);
                parsed_any = true;
            }
        }
    }

    if !parsed_any {
        scan_dotnet_assembly_bytes(xaba, out, auth_hints);
    }
}

fn decode_xalz_assembly(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 12 || &bytes[0..4] != b"XALZ" {
        return None;
    }
    let uncompressed_len = read_u32_le(bytes, 8)? as usize;
    decompress_lz4_block(&bytes[12..], uncompressed_len, MAX_XALZ_ASSEMBLY_BYTES)
}

/// Safe pure-Rust LZ4 raw block decoder with strict output bounds checks (for Xamarin `XALZ`).
fn decompress_lz4_block(src: &[u8], expected_len: usize, max_len: usize) -> Option<Vec<u8>> {
    if expected_len == 0 || expected_len > max_len {
        return None;
    }
    let mut dst = Vec::with_capacity(expected_len.min(1024 * 1024));
    let mut i = 0usize;
    while i < src.len() {
        let token = *src.get(i)?;
        i += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let b = *src.get(i)?;
                i += 1;
                lit_len = lit_len.checked_add(usize::from(b))?;
                if b != 255 {
                    break;
                }
            }
        }
        if dst.len().checked_add(lit_len)? > expected_len {
            return None;
        }
        let lit_end = i.checked_add(lit_len)?;
        dst.extend_from_slice(src.get(i..lit_end)?);
        i = lit_end;
        if i >= src.len() {
            break;
        }

        let offset = usize::from(read_u16_le(src, i)?);
        i += 2;
        if offset == 0 || offset > dst.len() {
            return None;
        }

        let mut match_len = usize::from(token & 0x0f).checked_add(4)?;
        if (token & 0x0f) == 15 {
            loop {
                let b = *src.get(i)?;
                i += 1;
                match_len = match_len.checked_add(usize::from(b))?;
                if b != 255 {
                    break;
                }
            }
        }
        if dst.len().checked_add(match_len)? > expected_len {
            return None;
        }
        if offset >= match_len {
            let start = dst.len() - offset;
            dst.extend_from_within(start..start + match_len);
        } else {
            for _ in 0..match_len {
                let byte = dst[dst.len() - offset];
                dst.push(byte);
            }
        }
    }
    Some(dst)
}

#[derive(Default)]
struct MobileFxHasher(u64);

impl std::hash::Hasher for MobileFxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.0;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            h = (h.rotate_left(5) ^ u64::from_ne_bytes(*chunk)).wrapping_mul(K);
        }
        if !rem.is_empty() {
            let mut tail = 0u64;
            for &b in rem {
                tail = (tail << 8) | u64::from(b);
            }
            h = (h.rotate_left(5) ^ tail).wrapping_mul(K);
        }
        self.0 = h;
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(K);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

type MobileFxBuildHasher = std::hash::BuildHasherDefault<MobileFxHasher>;

#[inline]
fn is_printable_ascii_byte(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

const MOBILE_AUTH_NEEDLES: &[&[u8]] = &[
    b"x-api-key",
    b"authorization: basic",
    b"www-authenticate: basic",
    b"basic_auth",
    b"basicauth",
    b"authorization: bearer",
    b"com.atproto.server.createsession",
    b"/api/v3/user/login",
    b"/api/authorize",
    b"accounts.google.com/o/oauth2",
    b"oauth2.googleapis.com/token",
    b"googleapis.com/oauth2/",
    b"com.googleusercontent.apps.",
    b"https://www.googleapis.com/auth/",
    b"https://mail.google.com/",
];

static MOBILE_AUTH_BYTES_AC: std::sync::LazyLock<Option<aho_corasick::AhoCorasick>> =
    std::sync::LazyLock::new(|| {
        aho_corasick::AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .kind(Some(aho_corasick::AhoCorasickKind::DFA))
            .build(MOBILE_AUTH_NEEDLES)
            .ok()
    });

static MOBILE_PRINTABLE_ENDPOINT_AC: std::sync::LazyLock<Option<aho_corasick::AhoCorasick>> =
    std::sync::LazyLock::new(|| {
        aho_corasick::AhoCorasick::new([b"/".as_slice(), b"graphql".as_slice()]).ok()
    });

static MOBILE_NATIVE_ENDPOINT_AC: std::sync::LazyLock<Option<aho_corasick::AhoCorasick>> =
    std::sync::LazyLock::new(|| {
        aho_corasick::AhoCorasick::new([
            b"/".as_slice(),
            b"graphql".as_slice(),
            b"app.bsky.".as_slice(),
            b"com.atproto.".as_slice(),
            b"chat.bsky.".as_slice(),
        ])
        .ok()
    });

static UTF16LE_ENDPOINT_AC: std::sync::LazyLock<Option<aho_corasick::AhoCorasick>> =
    std::sync::LazyLock::new(|| {
        aho_corasick::AhoCorasick::new([
            b"/\x00".as_slice(),
            b"g\x00r\x00a\x00p\x00h\x00q\x00l\x00".as_slice(),
        ])
        .ok()
    });

static UTF16LE_AUTH_AC: std::sync::LazyLock<Option<aho_corasick::AhoCorasick>> =
    std::sync::LazyLock::new(|| {
        let needles: Vec<Vec<u8>> = MOBILE_AUTH_NEEDLES
            .iter()
            .map(|n| {
                let mut v = Vec::with_capacity(n.len() * 2);
                for &b in *n {
                    v.push(b);
                    v.push(0);
                }
                v
            })
            .collect();
        aho_corasick::AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .kind(Some(aho_corasick::AhoCorasickKind::DFA))
            .build(&needles)
            .ok()
    });

fn scan_mobile_auth_hints_bytes(
    bounded: &[u8],
    filter_dart_noise: bool,
    scan_long_text: bool,
    auth_hints: &mut MobileAuthHints,
) {
    if auth_hints.has_api_key_header
        && auth_hints.has_basic_auth
        && auth_hints.has_bearer_auth
        && auth_hints.has_google_oauth
        && auth_hints.google_oauth_scopes.len() >= 16
    {
        return;
    }
    let Some(ac) = MOBILE_AUTH_BYTES_AC.as_ref() else {
        return;
    };
    const MAX_SEEN_AUTH_RUNS: usize = 16_384;
    let mut seen: std::collections::HashSet<&[u8], MobileFxBuildHasher> =
        std::collections::HashSet::with_hasher(MobileFxBuildHasher::default());
    let len = bounded.len();
    let mut pos = 0usize;
    while pos < len {
        let Some(m) = ac.find(&bounded[pos..]) else {
            break;
        };
        let mut start = pos + m.start();
        while start > 0 && is_printable_ascii_byte(bounded[start - 1]) {
            start -= 1;
        }
        let mut end = pos + m.end();
        while end < len && is_printable_ascii_byte(bounded[end]) {
            end += 1;
        }
        pos = end;

        if end - start >= 8 {
            let slice = &bounded[start..end];
            if seen.contains(slice) {
                continue;
            }
            if seen.len() < MAX_SEEN_AUTH_RUNS {
                seen.insert(slice);
            }
            if let Ok(text) = std::str::from_utf8(slice) {
                if filter_dart_noise && is_dart_sdk_noise_string(text) {
                    continue;
                }
                record_auth_hints_from_string(text, auth_hints);
                if scan_long_text && text.len() > 2048 {
                    record_auth_hints_from_text(text, auth_hints);
                }
            }
        }
    }
}

fn scan_dotnet_assembly_bytes(
    bytes: &[u8],
    out: &mut BTreeSet<String>,
    auth_hints: &mut MobileAuthHints,
) {
    scan_printable_ascii_endpoints(bytes, false, out, auth_hints);
    scan_utf16le_ascii_endpoints(bytes, out, auth_hints);
}

fn expand_utf16le_ascii_bounds(bounded: &[u8], match_start: usize, match_end: usize) -> (usize, usize) {
    let len = bounded.len();
    let mut start = match_start;
    while start >= 2 && is_printable_ascii_byte(bounded[start - 2]) && bounded[start - 1] == 0x00 {
        start -= 2;
    }
    let mut end = match_end;
    while end + 1 < len && is_printable_ascii_byte(bounded[end]) && bounded[end + 1] == 0x00 {
        end += 2;
    }
    (start, end)
}

fn decode_utf16le_ascii_into(slice: &[u8], run: &mut String) {
    run.clear();
    run.reserve(slice.len() / 2);
    for pair in slice.as_chunks::<2>().0 {
        run.push(pair[0] as char);
    }
}

/// Scans UTF-16LE encoded ASCII runs (`.NET` `#US` User String heap) regardless of even/odd
/// byte alignment using SIMD multi-pattern jump-scanning.
fn scan_utf16le_ascii_endpoints(
    bounded: &[u8],
    out: &mut BTreeSet<String>,
    auth_hints: &mut MobileAuthHints,
) {
    const MAX_SEEN_RUNS: usize = 65_536;
    let len = bounded.len();
    let mut run = String::new();

    if let Some(ac) = UTF16LE_ENDPOINT_AC.as_ref() {
        let mut seen: std::collections::HashSet<&[u8], MobileFxBuildHasher> =
            std::collections::HashSet::with_hasher(MobileFxBuildHasher::default());
        let mut pos = 0usize;
        while pos + 1 < len {
            let Some(m) = ac.find(&bounded[pos..]) else {
                break;
            };
            let (start, end) = expand_utf16le_ascii_bounds(bounded, pos + m.start(), pos + m.end());
            pos = end;
            if end - start >= 8 {
                let slice = &bounded[start..end];
                if seen.contains(slice) {
                    continue;
                }
                if seen.len() < MAX_SEEN_RUNS {
                    seen.insert(slice);
                }
                decode_utf16le_ascii_into(slice, &mut run);
                collect_endpoints_from_dex_string(&run, out);
            }
        }
    }

    if let Some(auth_ac) = UTF16LE_AUTH_AC.as_ref() {
        let mut seen: std::collections::HashSet<&[u8], MobileFxBuildHasher> =
            std::collections::HashSet::with_hasher(MobileFxBuildHasher::default());
        let mut pos = 0usize;
        while pos + 1 < len {
            let Some(m) = auth_ac.find(&bounded[pos..]) else {
                break;
            };
            let (start, end) = expand_utf16le_ascii_bounds(bounded, pos + m.start(), pos + m.end());
            pos = end;
            if end - start >= 16 {
                let slice = &bounded[start..end];
                if seen.contains(slice) {
                    continue;
                }
                if seen.len() < MAX_SEEN_RUNS {
                    seen.insert(slice);
                }
                decode_utf16le_ascii_into(slice, &mut run);
                record_auth_hints_from_string(&run, auth_hints);
            }
        }
    }
}

#[inline(always)]
fn non_printable_mask_u64_mobile(w: u64) -> u64 {
    const HI: u64 = 0x8080_8080_8080_8080;
    const LO: u64 = 0x2020_2020_2020_2020;
    const ONE: u64 = 0x0101_0101_0101_0101;
    let low7 = w & !HI;
    (w & HI) | (low7.wrapping_sub(LO) & HI) | (low7.wrapping_add(ONE) & HI)
}

#[inline(always)]
fn expand_printable_ascii_bounds_mobile(
    bytes: &[u8],
    match_start: usize,
    match_end: usize,
) -> (usize, usize) {
    let mut start = match_start;
    while start >= 8 {
        let s = start - 8;
        let w = u64::from_le_bytes([
            bytes[s],
            bytes[s + 1],
            bytes[s + 2],
            bytes[s + 3],
            bytes[s + 4],
            bytes[s + 5],
            bytes[s + 6],
            bytes[s + 7],
        ]);
        if non_printable_mask_u64_mobile(w) == 0 {
            start = s;
        } else {
            break;
        }
    }
    while start > 0 && is_printable_ascii_byte(bytes[start - 1]) {
        start -= 1;
    }

    let mut end = match_end;
    let (chunks, rem) = bytes[end..].as_chunks::<8>();
    let mut hit_terminator = false;
    for chunk in chunks {
        let mask = non_printable_mask_u64_mobile(u64::from_le_bytes(*chunk));
        if mask != 0 {
            end += (mask.trailing_zeros() >> 3) as usize;
            hit_terminator = true;
            break;
        }
        end += 8;
    }
    if !hit_terminator {
        for &b in rem {
            if is_printable_ascii_byte(b) {
                end += 1;
            } else {
                break;
            }
        }
    }
    (start, end)
}

fn scan_printable_ascii_endpoints(
    bounded: &[u8],
    filter_dart_noise: bool,
    out: &mut BTreeSet<String>,
    auth_hints: &mut MobileAuthHints,
) {
    const MAX_SEEN_RUNS: usize = 65_536;
    let len = bounded.len();

    if let Some(ac) = MOBILE_PRINTABLE_ENDPOINT_AC.as_ref() {
        let mut seen: std::collections::HashSet<&[u8], MobileFxBuildHasher> =
            std::collections::HashSet::with_hasher(MobileFxBuildHasher::default());
        let mut recent: [&[u8]; 16] = [&[]; 16];
        let mut pos = 0usize;
        while pos < len {
            let Some(m) = ac.find(&bounded[pos..]) else {
                break;
            };
            let (start, end) =
                expand_printable_ascii_bounds_mobile(bounded, pos + m.start(), pos + m.end());
            pos = end;

            let run_len = end - start;
            if run_len >= 4 {
                let slice = &bounded[start..end];
                let slot = (run_len
                    .wrapping_mul(31)
                    ^ usize::from(slice[0])
                    ^ (usize::from(slice[run_len - 1]) << 2))
                    & 15;
                if recent[slot] == slice {
                    continue;
                }
                if seen.contains(slice) {
                    recent[slot] = slice;
                    continue;
                }
                recent[slot] = slice;
                if seen.len() < MAX_SEEN_RUNS {
                    seen.insert(slice);
                }
                if let Ok(text) = std::str::from_utf8(slice) {
                    if filter_dart_noise && is_dart_sdk_noise_string(text) {
                        continue;
                    }
                    collect_endpoints_from_dex_string(text, out);
                }
            }
        }
    }

    scan_mobile_auth_hints_bytes(bounded, filter_dart_noise, false, auth_hints);
}

/// Scans printable ASCII runs in native ELF `.so` and Mach-O binaries, handling NUL-terminated
/// strings, non-NUL-terminated Rust `.rodata` concatenated route slices (`/_matrix/`, `/api/v`,
/// `/localapi/v`), and gRPC method paths (`/package.Service/Method`).
fn scan_native_binary_ascii_endpoints(
    bounded: &[u8],
    filter_dart_noise: bool,
    out: &mut BTreeSet<String>,
    auth_hints: &mut MobileAuthHints,
) {
    const MAX_SEEN_RUNS: usize = 65_536;
    let len = bounded.len();

    if let Some(ac) = MOBILE_NATIVE_ENDPOINT_AC.as_ref() {
        let mut seen: std::collections::HashSet<&[u8], MobileFxBuildHasher> =
            std::collections::HashSet::with_hasher(MobileFxBuildHasher::default());
        let mut recent: [&[u8]; 16] = [&[]; 16];
        let mut pos = 0usize;
        while pos < len {
            let Some(m) = ac.find(&bounded[pos..]) else {
                break;
            };
            let (start, end) =
                expand_printable_ascii_bounds_mobile(bounded, pos + m.start(), pos + m.end());
            pos = end;

            let run_len = end - start;
            if run_len >= 4 {
                let slice = &bounded[start..end];
                let slot = (run_len
                    .wrapping_mul(31)
                    ^ usize::from(slice[0])
                    ^ (usize::from(slice[run_len - 1]) << 2))
                    & 15;
                if recent[slot] == slice {
                    continue;
                }
                if seen.contains(slice) {
                    recent[slot] = slice;
                    continue;
                }
                recent[slot] = slice;
                if seen.len() < MAX_SEEN_RUNS {
                    seen.insert(slice);
                }
                if let Ok(text) = std::str::from_utf8(slice) {
                    if filter_dart_noise && is_dart_sdk_noise_string(text) {
                        continue;
                    }
                    collect_endpoints_from_dex_string(text, out);
                    if text.len() > MAX_DEX_URL_SCAN_BYTES
                        && (text.contains("http://") || text.contains("https://"))
                    {
                        collect_urls_from_text(text, out);
                    }
                    extract_concatenated_rodata_routes(text, out);
                    extract_grpc_paths_from_text(text, out);
                    extract_atproto_xrpc_from_string(text, out);
                }
            }
        }
    }

    scan_mobile_auth_hints_bytes(bounded, filter_dart_noise, true, auth_hints);
}

const RODATA_ROUTE_PREFIXES: &[&str] = &["/_matrix/", "/api/v", "/localapi/v"];

fn find_next_rodata_prefix(s: &str, from: usize) -> Option<usize> {
    let slice = s.get(from..)?;
    RODATA_ROUTE_PREFIXES
        .iter()
        .filter_map(|p| slice.find(p).map(|rel| from + rel))
        .min()
}

/// Splits non-NUL-terminated Rust/Go `.rodata` slices on concatenated route prefixes
/// (`/_matrix/`, `/api/v`, `/localapi/v`).
fn extract_concatenated_rodata_routes(text: &str, out: &mut BTreeSet<String>) {
    if !text.contains("/_matrix/") && !text.contains("/api/v") && !text.contains("/localapi/v") {
        return;
    }
    let mut search_from = 0usize;
    while let Some(start) = find_next_rodata_prefix(text, search_from) {
        let after_start = start + 1;
        let next_prefix = find_next_rodata_prefix(text, after_start);
        let next_http = text
            .get(after_start..)
            .and_then(|s| s.find("http://").or_else(|| s.find("https://")))
            .map(|rel| after_start + rel);
        let hard_end = match (next_prefix, next_http) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => text.len(),
        };

        let segment = &text[start..hard_end];
        let mut valid_len = 0usize;
        for (i, ch) in segment.char_indices() {
            if ch.is_ascii_alphanumeric()
                || matches!(ch, '_' | '.' | '/' | '{' | '}' | ':' | '-')
            {
                valid_len = i + ch.len_utf8();
            } else {
                break;
            }
        }
        let candidate = segment[..valid_len].trim_end_matches(['.', '-', '/']);
        if candidate.len() >= 6
            && candidate.len() <= 200
            && !candidate.contains("..")
            && !is_non_api_static_path(candidate)
        {
            let valid_prefix = if let Some(rest) = candidate.strip_prefix("/api/v") {
                is_versioned_api_tail(rest)
            } else if let Some(rest) = candidate.strip_prefix("/localapi/v") {
                is_versioned_api_tail(rest)
            } else {
                candidate.starts_with("/_matrix/")
            };
            if valid_prefix {
                out.insert(candidate.to_string());
            }
        }
        search_from = start.saturating_add(valid_len.max(1));
    }
}

fn grpc_path_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"/[a-z][a-z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)*\.[A-Z][A-Za-z0-9_]*/[A-Z][A-Za-z0-9_]*",
        )
        .ok()
    })
    .as_ref()
}

fn is_grpc_method_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let Some((service_part, method_part)) = rest.split_once('/') else {
        return false;
    };
    if method_part.is_empty()
        || method_part.contains('/')
        || !method_part
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase())
        || !method_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    let parts: Vec<&str> = service_part.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    let Some(first) = parts.first() else {
        return false;
    };
    let Some(last) = parts.last() else {
        return false;
    };
    if !first
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase())
        || !last.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
    {
        return false;
    }
    parts.iter().all(|seg| {
        !seg.is_empty()
            && seg.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

fn extract_grpc_paths_from_text(text: &str, out: &mut BTreeSet<String>) {
    if !text.contains('/') || !text.contains('.') {
        return;
    }
    let Some(re) = grpc_path_regex() else {
        return;
    };
    let bytes = text.as_bytes();
    for m in re.find_iter(text) {
        if m.start() >= 2 && &bytes[m.start() - 2..m.start()] == b":/" {
            continue;
        }
        let path = m.as_str();
        if path.len() <= 200 && !is_non_api_static_path(path) {
            out.insert(path.to_string());
        }
    }
}

fn is_valid_atproto_nsid(nsid: &str) -> bool {
    if nsid.len() < 10 || nsid.len() > 160 {
        return false;
    }
    if !(nsid.starts_with("app.bsky.")
        || nsid.starts_with("com.atproto.")
        || nsid.starts_with("chat.bsky."))
    {
        return false;
    }
    let parts: Vec<&str> = nsid.split('.').collect();
    if parts.len() < 4 {
        return false;
    }
    let Some(last) = parts.last() else {
        return false;
    };
    if last.len() < 2
        || !last.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        || !last.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return false;
    }
    if matches!(
        last.to_ascii_lowercase().as_str(),
        "js" | "ts" | "json" | "png" | "jpg" | "svg" | "css" | "html" | "xml" | "txt"
    ) {
        return false;
    }
    parts[..parts.len() - 1].iter().all(|seg| {
        !seg.is_empty()
            && seg.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn extract_atproto_xrpc_from_string(s: &str, out: &mut BTreeSet<String>) {
    let trimmed = s.trim();
    let candidate = trimmed.strip_prefix("/xrpc/").unwrap_or(trimmed);
    let candidate = candidate.split(['?', '#']).next().unwrap_or(candidate);
    if is_valid_atproto_nsid(candidate) {
        out.insert(format!("/xrpc/{candidate}"));
    }
}

fn atproto_nsid_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:/xrpc/|["'])((?:app\.bsky|com\.atproto|chat\.bsky)\.[a-zA-Z0-9-]+(?:\.[a-zA-Z][a-zA-Z0-9-]*)+)"#,
        )
        .ok()
    })
    .as_ref()
}

fn extract_atproto_xrpc_from_text(text: &str, out: &mut BTreeSet<String>) {
    if !text.contains("app.bsky.") && !text.contains("com.atproto.") && !text.contains("chat.bsky.")
    {
        return;
    }
    let Some(re) = atproto_nsid_regex() else {
        return;
    };
    for cap in re.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let nsid = m.as_str();
            if is_valid_atproto_nsid(nsid) {
                out.insert(format!("/xrpc/{nsid}"));
            }
        }
    }
}

fn is_dart_sdk_noise_string(text: &str) -> bool {
    text.starts_with("package:")
        || text.starts_with("dart:")
        || text.starts_with("org-dartlang-")
        || text.starts_with("file:///")
}

fn align4(offset: usize) -> Option<usize> {
    offset.checked_add(3).map(|v| v & !3)
}

/// Streams the string table of a Hermes HBC bytecode bundle (`c6 1f bc 03 c1 03 19 1f`)
/// in pure safe Rust without allocating a `Vec<String>`, preserving exact string boundaries
/// even though Hermes packs strings contiguously without NUL terminators.
/// Returns `true` if at least one string was decoded.
fn for_each_hermes_string<'a, F>(bytes: &'a [u8], mut f: F) -> bool
where
    F: FnMut(Cow<'a, str>),
{
    if bytes.len() < 128 || !is_hermes_bytecode(bytes) {
        return false;
    }
    let Some(version) = read_u32_le(bytes, 8) else {
        return false;
    };
    let (
        Some(func_count),
        Some(string_kind_count),
        Some(identifier_count),
        Some(string_count),
        Some(overflow_count),
        Some(string_storage_size),
    ) = (
        read_u32_le(bytes, 40).map(|v| v as usize),
        read_u32_le(bytes, 44).map(|v| v as usize),
        read_u32_le(bytes, 48).map(|v| v as usize),
        read_u32_le(bytes, 52).map(|v| v as usize),
        read_u32_le(bytes, 56).map(|v| v as usize),
        read_u32_le(bytes, 60).map(|v| v as usize),
    )
    else {
        return false;
    };

    if string_count == 0 || string_storage_size == 0 {
        return false;
    }

    // Hermes HBC v96+ packs SmallFuncHeader into 12 bytes (3 u32s); earlier versions use 16 bytes.
    let func_header_size = if version >= 96 { 12usize } else { 16usize };
    let Some(small_str_off) = func_count
        .checked_mul(func_header_size)
        .and_then(|n| 128usize.checked_add(n))
        .and_then(align4)
        .and_then(|p| p.checked_add(string_kind_count.checked_mul(4)?))
        .and_then(align4)
        .and_then(|p| p.checked_add(identifier_count.checked_mul(4)?))
        .and_then(align4)
    else {
        return false;
    };
    let Some(overflow_str_off) = string_count
        .checked_mul(4)
        .and_then(|n| small_str_off.checked_add(n))
        .and_then(align4)
    else {
        return false;
    };
    let Some(storage_off) = overflow_count
        .checked_mul(8)
        .and_then(|n| overflow_str_off.checked_add(n))
        .and_then(align4)
    else {
        return false;
    };

    if storage_off >= bytes.len() {
        return false;
    }
    let storage_end = storage_off.saturating_add(string_storage_size).min(bytes.len());

    let count = string_count.min(MAX_HERMES_STRING_COUNT);
    let mut decoded_any = false;
    let mut utf16_units: Vec<u16> = Vec::new();

    for idx in 0..count {
        let Some(entry_off) = idx
            .checked_mul(4)
            .and_then(|o| small_str_off.checked_add(o))
        else {
            return decoded_any;
        };
        let Some(val) = read_u32_le(bytes, entry_off) else {
            return decoded_any;
        };
        let is_utf16 = (val & 1) != 0;
        let mut off = ((val >> 1) & 0x7f_ffff) as usize;
        let mut len = ((val >> 24) & 0xff) as usize;

        if len == 0xff {
            if off >= overflow_count {
                continue;
            }
            let Some(ov_off) = off
                .checked_mul(8)
                .and_then(|o| overflow_str_off.checked_add(o))
            else {
                return decoded_any;
            };
            let (Some(o2), Some(l2)) = (
                read_u32_le(bytes, ov_off).map(|v| v as usize),
                ov_off
                    .checked_add(4)
                    .and_then(|p| read_u32_le(bytes, p))
                    .map(|v| v as usize),
            ) else {
                return decoded_any;
            };
            off = o2;
            len = l2;
        }
        if len == 0 || len > MAX_HERMES_STRING_BYTES {
            continue;
        }
        let Some(start) = storage_off.checked_add(off) else {
            return decoded_any;
        };
        if is_utf16 {
            let Some(byte_len) = len.checked_mul(2) else {
                return decoded_any;
            };
            if byte_len > MAX_HERMES_STRING_BYTES {
                continue;
            }
            let Some(end) = start.checked_add(byte_len) else {
                return decoded_any;
            };
            if end > storage_end {
                continue;
            }
            let Some(raw) = bytes.get(start..end) else {
                continue;
            };
            utf16_units.clear();
            utf16_units.extend(
                raw.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&pair| u16::from_le_bytes(pair)),
            );
            f(Cow::Owned(String::from_utf16_lossy(&utf16_units)));
            decoded_any = true;
        } else {
            let Some(end) = start.checked_add(len) else {
                return decoded_any;
            };
            if end > storage_end {
                continue;
            }
            let Some(raw) = bytes.get(start..end) else {
                continue;
            };
            if let Ok(s) = std::str::from_utf8(raw) {
                f(Cow::Borrowed(s));
            } else {
                f(String::from_utf8_lossy(raw));
            }
            decoded_any = true;
        }
    }

    decoded_any
}

fn is_scannable_text_entry(lower_name: &str) -> bool {
    lower_name.ends_with(".json")
        || lower_name.ends_with(".xml")
        || lower_name.ends_with(".txt")
        || lower_name.ends_with(".properties")
        || lower_name.ends_with(".js")
        || lower_name.ends_with(".mjs")
        || lower_name.ends_with(".proto")
        || lower_name.ends_with(".cfg")
        || lower_name.ends_with(".conf")
}

/// Identifies mobile archive entries that only contain license/library metadata, well-known
/// protobuf descriptor definitions, public suffix lists, word dictionaries, or third-party
/// runtime `.so` libraries (never real app API endpoints).
fn is_noise_apk_entry(lower_name: &str) -> bool {
    lower_name.starts_with("meta-inf/")
        || lower_name.starts_with("google/protobuf/")
        || lower_name.contains("/licenses/")
        || lower_name.ends_with("/license.txt")
        || lower_name.ends_with("/notice.txt")
        || lower_name == "license.txt"
        || lower_name == "notice.txt"
        || lower_name.ends_with("/aboutlibraries.json")
        || lower_name == "aboutlibraries.json"
        || lower_name.contains("public-suffix-list")
        || lower_name.contains("publicsuffix")
        || (lower_name.contains("/dictionaries/") && lower_name.ends_with(".txt"))
        || (lower_name.ends_with(".so")
            && lower_name
                .rsplit('/')
                .next()
                .is_some_and(is_third_party_runtime_so))
}

/// Detects Mikepenz AboutLibraries JSON resources even when R8/aapt2 obfuscates their path
/// (e.g., `res/M7.json`).
fn is_aboutlibraries_json(text: &str) -> bool {
    let mut end = text.len().min(2048);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let head = &text[..end];
    head.contains("\"libraries\"")
        && head.contains("\"uniqueId\"")
        && (head.contains("\"artifactVersion\"") || head.contains("\"developers\""))
}

/// Validates that a parsed URL host is a plausible public FQDN or IPv4 address rather than a
/// single-label token, leading/trailing dot artifact, underscore identifier, or file-extension
/// pseudo-TLD (e.g., `http://.css`, `http://according`, `http://www.`, `http://site_name`).
fn is_valid_api_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') || host.starts_with('-') || host.ends_with('-')
    {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return false;
        }
    }
    // Allow valid IPv4 addresses (loopback/unspecified are filtered separately in is_ignored_url).
    if labels.len() == 4 && labels.iter().all(|l| l.parse::<u8>().is_ok()) {
        return true;
    }
    // Reject 2-label `www.<word>` pseudo-hosts (e.g. `https://www.recent`, `https://www.world`,
    // `http://www.wencodeuricomponent`) — real `www.` FQDNs have at least 3 labels.
    if labels.len() == 2 && labels[0].eq_ignore_ascii_case("www") {
        return false;
    }
    let tld = labels[labels.len() - 1].to_ascii_lowercase();
    if tld.starts_with("xn--") && tld.len() >= 6 {
        return true;
    }
    if tld.len() < 2 || tld.len() > 24 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    // 2-letter ccTLDs: allow ASCII 2-letter codes except common code/archive file extensions.
    if tld.len() == 2 {
        return !matches!(
            tld.as_str(),
            "js" | "ts" | "kt" | "gz" | "go" | "py" | "rb" | "rs" | "so" | "xz" | "7z"
        );
    }
    // 3+ letter TLDs: require a recognized gTLD / service TLD (rejects arbitrary concatenated
    // English words / JS fragments like `.recent`, `.interpretation`, `.wencodeuricomponent`).
    is_plausible_gtld(&tld)
}

fn is_plausible_gtld(tld: &str) -> bool {
    matches!(
        tld,
        // Classic & infrastructure gTLDs
        "com"
            | "org"
            | "net"
            | "edu"
            | "gov"
            | "mil"
            | "int"
            | "info"
            | "biz"
            | "name"
            | "pro"
            | "mobi"
            | "coop"
            | "aero"
            | "museum"
            | "jobs"
            | "travel"
            | "tel"
            | "cat"
            | "asia"
            | "post"
            | "arpa"
            | "onion"
            // Test/RFC-2606 example TLD used in unit fixtures
            | "example"
            // Common tech, app, cloud, and service gTLDs
            | "app"
            | "dev"
            | "cloud"
            | "api"
            | "tech"
            | "xyz"
            | "top"
            | "site"
            | "online"
            | "store"
            | "shop"
            | "web"
            | "page"
            | "link"
            | "live"
            | "run"
            | "pub"
            | "fun"
            | "one"
            | "lol"
            | "wtf"
            | "ooo"
            | "vip"
            | "win"
            | "world"
            | "red"
            | "blue"
            | "pink"
            | "black"
            | "gold"
            | "plus"
            | "zone"
            | "cool"
            | "guru"
            | "life"
            | "news"
            | "blog"
            | "wiki"
            | "chat"
            | "mail"
            | "host"
            | "codes"
            | "code"
            | "tools"
            | "works"
            | "space"
            | "media"
            | "video"
            | "audio"
            | "music"
            | "photo"
            | "photos"
            | "games"
            | "game"
            | "play"
            | "stream"
            | "watch"
            | "show"
            | "radio"
            | "press"
            | "today"
            | "digital"
            | "network"
            | "systems"
            | "solutions"
            | "services"
            | "software"
            | "support"
            | "security"
            | "privacy"
            | "finance"
            | "money"
            | "bank"
            | "pay"
            | "cash"
            | "exchange"
            | "market"
            | "trade"
            | "capital"
            | "ventures"
            | "fund"
            | "credit"
            | "insure"
            | "health"
            | "care"
            | "clinic"
            | "fitness"
            | "social"
            | "community"
            | "forum"
            | "club"
            | "team"
            | "group"
            | "family"
            | "house"
            | "home"
            | "land"
            | "city"
            | "town"
            | "earth"
            | "global"
            | "center"
            | "studio"
            | "design"
            | "art"
            | "agency"
            | "company"
            | "computer"
            | "commerce"
            | "organic"
            | "foundation"
            | "institute"
            | "academy"
            | "school"
            | "college"
            | "university"
            | "science"
            | "research"
            | "energy"
            | "eco"
            | "green"
            | "bio"
            | "farm"
            | "food"
            | "coffee"
            | "cafe"
            | "hotel"
            | "flights"
            | "tours"
            | "guide"
            | "tips"
            | "help"
            | "how"
            | "fyi"
            | "diy"
            | "expert"
            | "reviews"
            | "report"
            | "directory"
            | "events"
            | "tickets"
            | "deals"
            | "sale"
            | "promo"
            | "free"
            | "direct"
            | "express"
            | "delivery"
            | "auto"
            | "cars"
            | "car"
            | "bike"
            | "pet"
            | "vet"
            | "law"
            | "legal"
            | "tax"
            | "consulting"
            | "marketing"
            | "email"
            | "domains"
            | "hosting"
            | "bot"
            | "box"
            | "foo"
            | "mov"
            | "nexus"
            | "meme"
            | "ing"
            | "phd"
            | "prof"
            | "rsvp"
            | "channel"
            | "search"
            | "map"
            | "new"
            | "now"
            | "day"
            | "gle"
            | "goog"
            | "google"
            | "android"
            | "chrome"
            | "youtube"
            | "aws"
            | "azure"
            | "apple"
            | "microsoft"
            | "github"
            | "gitlab"
            | "mozilla"
            | "ubuntu"
            | "debian"
            | "linux"
    )
}

fn mobile_host_matches_domain(h: &str, domain: &str) -> bool {
    h == domain
        || (h.len() > domain.len()
            && h.ends_with(domain)
            && h.as_bytes()[h.len() - domain.len() - 1] == b'.')
}

fn url_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"https?://[A-Za-z0-9._-]+(?::[0-9]+)?(?:/[A-Za-z0-9_./{}$:-]*)?"#).ok()
    })
    .as_ref()
}

fn is_ignored_url(url_str: &str) -> bool {
    let lower = url_str.to_ascii_lowercase();
    if lower.starts_with("http://schemas.android.com")
        || lower.starts_with("https://schemas.android.com")
        || lower.starts_with("http://www.apple.com/dtds")
        || lower.starts_with("https://www.apple.com/dtds")
        || lower.starts_with("http://www.w3.org")
        || lower.starts_with("https://www.w3.org")
        || lower.starts_with("http://ns.adobe.com")
        || lower.starts_with("https://ns.adobe.com")
        || lower.starts_with("http://schemas.xmlsoap.org")
        || lower.starts_with("https://schemas.xmlsoap.org")
        || lower.starts_with("http://schemas.microsoft.com")
        || lower.starts_with("https://schemas.microsoft.com")
    {
        return true;
    }

    let Ok(u) = url::Url::parse(url_str) else {
        return true;
    };
    let Some(host) = u.host_str() else {
        return true;
    };
    let h = host.to_ascii_lowercase();
    if !is_valid_api_host(&h) {
        return true;
    }
    const IGNORED_MOBILE_DOMAINS: &[&str] = &[
        "liberapay.com",
        "opencollective.com",
        "paypal.me",
        "patreon.com",
        "ko-fi.com",
        "discord.gg",
        "t.me",
        "reddit.com",
        "twitter.com",
        "instagram.com",
        "threads.net",
        "stackoverflow.com",
        "choosealicense.com",
        "unlicense.org",
        "lwn.net",
        "some.tld",
        "in.appcenter.ms",
        "cdn.jsdelivr.net",
        "openfontlicense.org",
        "google-analytics.com",
        "cleaninsights.org",
        "ftp.gnome.org",
        "download.qemu.org",
        "gnupg.org",
        "codemirror.net",
        "momentjs.com",
        "unicode.org",
        "capacitorjs.com",
        "test.com",
        "fcmregistrations.googleapis.com",
        "api.maptiler.com",
        "api.redgifs.com",
        "axios-http.com",
        "apps.apple.com",
        "0x0.st",
    ];
    if matches!(
        h.as_str(),
        "example.com" | "www.example.com" | "home.example.com" | "example.org" | "www.example.org"
    ) || IGNORED_MOBILE_DOMAINS
        .iter()
        .any(|d| mobile_host_matches_domain(&h, d))
    {
        return true;
    }
    if matches!(
        h.as_str(),
        "localhost"
            | "127.0.0.1"
            | "0.0.0.0"
            | "::1"
            | "[::1]"
            | "schemas.android.com"
            | "schemas.microsoft.com"
            | "www.w3.org"
            | "ns.adobe.com"
            | "schemas.xmlsoap.org"
            | "apache.org"
            | "www.apache.org"
            | "xml.org"
            | "www.xml.org"
            | "xmlpull.org"
            | "dashif.org"
            | "opengis.net"
            | "www.opengis.net"
            | "xml.fmi.fi"
            | "inspire.ec.europa.eu"
            | "www.allette.com.au"
            | "purl.org"
            | "xmlns.com"
            | "creativecommons.org"
            | "opensource.org"
            | "gnu.org"
            | "www.gnu.org"
            | "fsf.org"
            | "www.fsf.org"
            | "mozilla.org"
            | "www.mozilla.org"
            | "developer.mozilla.org"
            | "developer.android.com"
            | "source.android.com"
            | "cs.android.com"
            | "developer.apple.com"
            | "developers.google.com"
            | "cloud.google.com"
            | "code.google.com"
            | "google.com"
            | "www.google.com"
            | "google.aip.dev"
            | "protobuf.dev"
            | "issuetracker.google.com"
            | "play.google.com"
            | "g.co"
            | "goo.gle"
            | "kotlinlang.org"
            | "jetbrains.com"
            | "www.jetbrains.com"
            | "youtrack.jetbrains.com"
            | "dagger.dev"
            | "aomedia.org"
            | "dummy.placeholder"
            | "github.com"
            | "raw.githubusercontent.com"
            | "gitlab.com"
            | "bitbucket.org"
            | "tools.ietf.org"
            | "datatracker.ietf.org"
            | "rfc-editor.org"
            | "www.rfc-editor.org"
            | "semver.org"
            | "jspecify.org"
            | "errorprone.info"
            | "checkerframework.org"
            | "junit.org"
            | "www.junit.org"
            | "hamcrest.org"
            | "robolectric.org"
            | "reactive-streams.org"
            | "www.reactive-streams.org"
            | "nexus.sonatype.org"
            | "eclipse.org"
            | "www.eclipse.org"
            | "bouncycastle.org"
            | "www.bouncycastle.org"
            | "icu.unicode.org"
            | "www.json.org"
            | "acra.ch"
            | "dev.w3.org"
            | "unlicense.org"
            | "default.url"
            | "crbug.com"
            | "kotl.in"
            | "r.android.com"
            | "docs.sentry.io"
            | "sentry.io"
            | "firebase.google.com"
            | "ocsp.apple.com"
            | "crl.apple.com"
            | "certs.apple.com"
            | "timestamp.apple.com"
            | "timestamp.digicert.com"
            | "docs.rs"
            | "via.placeholder.com"
            | "json-schema.org"
            | "flutter.dev"
            | "api.flutter.dev"
            | "docs.flutter.dev"
            | "pub.dev"
            | "dart.dev"
            | "reactnative.dev"
            | "react.dev"
            | "reactnavigation.org"
            | "redux.js.org"
            | "rnfirebase.io"
            | "expo.dev"
            | "docs.expo.dev"
            | "docs.swmansion.com"
            | "electronjs.org"
            | "registry.npmjs.org"
            | "npms.io"
            | "typia.io"
            | "nitro.margelo.com"
            | "fb.me"
            | "www.apple.com"
            | "itunes.apple.com"
            | "clients3.google.com"
            | "codeberg.org"
            | "bugs.chromium.org"
            | "bugzilla.mozilla.org"
            | "html.spec.whatwg.org"
            | "developer.microsoft.com"
            | "www.owasp.org"
            | "www.android.com"
            | "cdn.mathjax.org"
            | "www.mathjax.org"
            | "cdnjs.cloudflare.com"
            | "www.jsdelivr.com"
            | "app-measurement.com"
            | "firebase-settings.crashlytics.com"
            | "firebaseinstallations.googleapis.com"
            | "pagead2.googlesyndication.com"
            | "www.googleadservices.com"
            | "bugsnag.com"
            | "www.bugsnag.com"
            | "docs.bugsnag.com"
            | "notify.bugsnag.com"
            | "sessions.bugsnag.com"
            | "www.example.com"
            | "foo.com"
            | "goo.gl"
            | "dev.to"
            | "mathiasbynens.be"
            | "mths.be"
            | "modernizr.com"
            | "www.andismith.com"
            | "www.thespanner.co.uk"
            | "dontkillmyapp.com"
            | "drift.simonbinder.eu"
    ) || h.starts_with("127.")
        || h.starts_with("crash.")
        || h.ends_with(".github.io")
        || h.ends_with(".googlesource.com")
        || h.ends_with(".googlecode.com")
        || h.ends_with(".sourceforge.net")
        || h.ends_with(".apache.org")
    {
        return true;
    }
    if is_non_api_static_path(u.path()) {
        return true;
    }

    false
}

fn is_non_api_static_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("/licenses")
        || lower.contains("/license")
        || lower.contains("/legal/")
        || lower.contains("/blob/")
        || lower.contains("/raw/")
        || lower.contains("/sax/features/")
        || lower.contains("/sax/properties/")
        || lower.contains("/xml/features/")
        || lower.contains("/schema/")
        || lower.contains("/schemas/")
        || lower.contains("/gml/")
        || lower.contains("/wfs/")
        || lower.contains("/mpl/")
        || lower.contains("/drm/")
        || lower.contains("/guidelines/")
        || lower.contains("/property/accessexternal")
        || lower.contains("/-/wikis/")
        || lower.contains("/wiki/")
        || lower.contains("/2007/ops")
        || lower == "/ofl"
        || lower.starts_with("/ofl/")
        || lower.ends_with("/ofl")
    {
        return true;
    }
    const STATIC_EXTS: &[&str] = &[
        ".ttf", ".otf", ".woff", ".woff2", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg",
        ".ico", ".pdf", ".md", ".txt", ".kt", ".java", ".swift", ".dart", ".xml", ".xsd", ".dtd",
        ".html", ".htm", ".css", ".zip", ".apk", ".jar", ".class", ".der", ".crl", ".plist",
        ".dmg", ".trustcache", ".crt", ".cer", ".pem", ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz",
        ".tar",
    ];
    STATIC_EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn quoted_api_path_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"["'](/(?:api|rest|v[0-9]+)/[A-Za-z0-9_./{}:-]+)["']"#).ok()
    })
    .as_ref()
}

fn collect_urls_from_text(text: &str, out: &mut BTreeSet<String>) {
    if memchr::memmem::find(text.as_bytes(), b"://").is_some()
        && let Some(re) = url_regex()
    {
        for m in re.find_iter(text) {
            let url_str = m.as_str().trim_end_matches(['.', ',', ';', ')', ']', '"', '\'']);
            if is_ignored_url(url_str) {
                continue;
            }
            out.insert(url_str.to_string());
        }
    }
    if memchr::memchr(b'/', text.as_bytes()).is_some()
        && (text.contains("/api/") || text.contains("/rest/") || text.contains("/v"))
        && let Some(re) = quoted_api_path_regex()
    {
        for cap in re.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                let path = m.as_str();
                if !is_non_api_static_path(path) {
                    out.insert(path.to_string());
                }
            }
        }
    }
}

fn collect_endpoints_from_text(text: &str, out: &mut BTreeSet<String>) {
    collect_urls_from_text(text, out);
    for route in extract_js_routes(text) {
        if !contains_path_whitespace(&route) {
            out.insert(route);
        }
    }
}

fn is_versioned_api_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/v") else {
        return false;
    };
    is_versioned_api_tail(rest)
}

fn is_versioned_api_path_no_slash(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('v') else {
        return false;
    };
    is_versioned_api_tail(rest)
}

fn is_versioned_api_tail(rest: &str) -> bool {
    let Some((ver, tail)) = rest.split_once('/') else {
        return false;
    };
    !ver.is_empty()
        && ver.len() <= 2
        && ver.chars().all(|c| c.is_ascii_digit())
        && tail
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '{')
}

/// Detects OpenAPI / Retrofit / Ktor parameterized REST route templates such as
/// `/Items/{itemId}/PlaybackInfo` or `/Audio/{itemId}/universal` that do not start with `/api/`.
fn is_parameterized_rest_path(path: &str) -> bool {
    if !path.starts_with('/') || !path.contains('{') || !path.contains('}') {
        return false;
    }
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 {
        return false;
    }
    let first = segs[0];
    if first.is_empty()
        || !first.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        || !first
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return false;
    }
    let mut has_named_param = false;
    for seg in &segs {
        let Some(cleaned) = normalize_template_braces(seg) else {
            return false;
        };
        if let Some(open) = cleaned.find('{')
            && let Some(close) = cleaned[open + 1..].find('}')
        {
            let inner = &cleaned[open + 1..open + 1 + close];
            if inner.bytes().next().is_some_and(|b| b.is_ascii_alphabetic()) {
                has_named_param = true;
            }
        }
    }
    has_named_param
}

/// Upper bound on DEX string length scanned for embedded URLs; skips multi-kilobyte
/// static compression dictionaries (e.g., Brotli `DictionaryData`) that contain random
/// `http://` word concatenations.
const MAX_DEX_URL_SCAN_BYTES: usize = 2048;

fn collect_endpoints_from_dex_string(s: &str, out: &mut BTreeSet<String>) {
    if memchr::memchr(b'/', s.as_bytes()).is_none() {
        let trimmed = s.trim();
        let path_only = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
        if path_only == "graphql" {
            out.insert("/graphql".to_string());
        }
        return;
    }
    if s.len() <= MAX_DEX_URL_SCAN_BYTES && (s.contains("http://") || s.contains("https://")) {
        collect_urls_from_text(s, out);
    }

    let trimmed = s.trim();
    if trimmed.len() < 4 || trimmed.len() > 256 {
        return;
    }
    let path_only = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    if path_only.contains("..")
        || !path_only.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '{' | '}' | ':' | '-')
        })
    {
        return;
    }

    // Support both leading-slash routes ("/api/v1/...", "/rest/...", "/Items/{itemId}") and
    // Retrofit-style relative routes ("api/v1/statuses/{id}", "rest/...", "oauth/token",
    // "v1/users/{id}", "graphql").
    let with_slash: Cow<'_, str> = if path_only.starts_with('/') {
        Cow::Borrowed(path_only)
    } else if path_only.starts_with("api/")
        || path_only.starts_with("rest/")
        || path_only.starts_with("oauth/")
        || path_only.starts_with("_matrix/")
        || path_only.starts_with("xrpc/")
        || path_only == "graphql"
        || path_only.starts_with("graphql/")
        || is_versioned_api_path_no_slash(path_only)
    {
        Cow::Owned(format!("/{path_only}"))
    } else {
        return;
    };

    let is_api = with_slash.starts_with("/api/")
        || with_slash.starts_with("/rest/")
        || with_slash.starts_with("/_matrix/")
        || with_slash
            .strip_prefix("/localapi/v")
            .is_some_and(is_versioned_api_tail)
        || with_slash.starts_with("/xrpc/")
        || with_slash == "/graphql"
        || with_slash.starts_with("/graphql/")
        || with_slash.starts_with("/oauth/")
        || is_versioned_api_path(&with_slash)
        || is_parameterized_rest_path(&with_slash)
        || is_grpc_method_path(&with_slash);
    if is_api && !is_non_api_static_path(&with_slash) {
        out.insert(with_slash.into_owned());
    }
}

fn extract_plist_string_for_key(xml: &str, key: &str) -> Option<String> {
    let pattern = format!(
        r"(?s)<key>\s*{}\s*</key>\s*<string>(.*?)</string>",
        regex::escape(key)
    );
    let re = Regex::new(&pattern).ok()?;
    let cap = re.captures(xml)?;
    let val = cap.get(1)?.as_str().trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_plist_string_array_for_key(xml: &str, key: &str) -> Vec<String> {
    let pattern = format!(
        r"(?s)<key>\s*{}\s*</key>\s*<array>(.*?)</array>",
        regex::escape(key)
    );
    let mut results = Vec::new();
    let Ok(re_arr) = Regex::new(&pattern) else {
        return results;
    };
    let Ok(re_str) = Regex::new(r"(?s)<string>(.*?)</string>") else {
        return results;
    };
    for cap in re_arr.captures_iter(xml) {
        if let Some(inner) = cap.get(1) {
            for scap in re_str.captures_iter(inner.as_str()) {
                if let Some(m) = scap.get(1) {
                    let s = m.as_str().trim();
                    if !s.is_empty() {
                        results.push(s.to_string());
                    }
                }
            }
        }
    }
    results
}

fn extract_plist_dict_keys_for_key(xml: &str, key: &str) -> Vec<String> {
    let marker = format!("<key>{key}</key>");
    let Some(pos) = xml.find(&marker) else {
        return Vec::new();
    };
    let rest = &xml[pos + marker.len()..];
    let Some(dict_start_rel) = rest.find("<dict>") else {
        return Vec::new();
    };
    let after_open = &rest[dict_start_rel + "<dict>".len()..];

    // Walk top-level <key>...</key> entries at nesting depth 0 inside this <dict>.
    let mut keys = Vec::new();
    let mut depth = 0usize;
    let mut i = 0usize;
    let bytes = after_open.as_bytes();

    while let Some(rel) = memchr::memchr(b'<', &bytes[i..]) {
        i += rel;
        let rest_bytes = &bytes[i..];
        if rest_bytes.starts_with(b"<dict>") {
            depth += 1;
            i += b"<dict>".len();
        } else if rest_bytes.starts_with(b"</dict>") {
            if depth == 0 {
                break;
            }
            depth -= 1;
            i += b"</dict>".len();
        } else if depth == 0 && rest_bytes.starts_with(b"<key>") {
            let kstart = i + b"<key>".len();
            if let Some(kend_rel) = after_open[kstart..].find("</key>") {
                let domain = after_open[kstart..kstart + kend_rel].trim();
                if !domain.is_empty() {
                    keys.push(domain.to_string());
                }
                i = kstart + kend_rel + b"</key>".len();
            } else {
                break;
            }
        } else {
            i += 1;
        }
    }

    keys
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_be_uint(bytes: &[u8], offset: usize, size: usize) -> Option<u64> {
    if size == 0 || size > 8 {
        return None;
    }
    let end = offset.checked_add(size)?;
    let slice = bytes.get(offset..end)?;
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}

#[derive(Debug, Clone, Copy)]
struct BplistTrailer {
    offset_int_size: usize,
    object_ref_size: usize,
    num_objects: usize,
    top_object: usize,
    offset_table_offset: usize,
}

fn parse_bplist00_trailer(bytes: &[u8]) -> Result<BplistTrailer, ToolError> {
    if bytes.len() < 40 || !bytes.starts_with(b"bplist00") {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "input is not a valid Apple binary plist (missing 'bplist00' header or 32-byte trailer)",
        ));
    }
    let trailer_start = bytes.len() - 32;
    let offset_int_size = usize::from(bytes[trailer_start + 6]);
    let object_ref_size = usize::from(bytes[trailer_start + 7]);

    if !matches!(offset_int_size, 1 | 2 | 4 | 8) || !matches!(object_ref_size, 1 | 2 | 4 | 8) {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "invalid bplist00 trailer: unsupported offset or reference integer width",
        ));
    }

    let num_objects = read_be_uint(bytes, trailer_start + 8, 8)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, "invalid bplist00 object count"))?;
    let top_object = read_be_uint(bytes, trailer_start + 16, 8)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, "invalid bplist00 top object index"))?;
    let offset_table_offset = read_be_uint(bytes, trailer_start + 24, 8)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, "invalid bplist00 offset table offset"))?;

    let table_len = num_objects
        .checked_mul(offset_int_size)
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, "bplist00 offset table size overflow"))?;
    let table_end = offset_table_offset
        .checked_add(table_len)
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, "bplist00 offset table end overflow"))?;

    if offset_table_offset < 8 || table_end > trailer_start {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "invalid bplist00 trailer: offset table falls outside payload bounds",
        ));
    }

    Ok(BplistTrailer {
        offset_int_size,
        object_ref_size,
        num_objects,
        top_object,
        offset_table_offset,
    })
}

fn bplist00_object_offset(bytes: &[u8], trailer: BplistTrailer, index: usize) -> Option<usize> {
    if index >= trailer.num_objects {
        return None;
    }
    let pos = trailer
        .offset_table_offset
        .checked_add(index.checked_mul(trailer.offset_int_size)?)?;
    let off = usize::try_from(read_be_uint(bytes, pos, trailer.offset_int_size)?).ok()?;
    if off >= 8 && off < trailer.offset_table_offset {
        Some(off)
    } else {
        None
    }
}

fn parse_bplist00_count(bytes: &[u8], obj_off: usize, limit: usize) -> Option<(usize, usize)> {
    let marker = *bytes.get(obj_off)?;
    let low = marker & 0x0f;
    if low < 0x0f {
        Some((usize::from(low), obj_off.checked_add(1)?))
    } else {
        let int_marker_pos = obj_off.checked_add(1)?;
        if int_marker_pos >= limit {
            return None;
        }
        let int_marker = *bytes.get(int_marker_pos)?;
        if (int_marker >> 4) != 0x1 {
            return None;
        }
        let exp = int_marker & 0x0f;
        if exp > 3 {
            return None;
        }
        let int_size = 1usize << exp;
        let int_start = int_marker_pos.checked_add(1)?;
        let data_start = int_start.checked_add(int_size)?;
        if data_start > limit {
            return None;
        }
        let count = usize::try_from(read_be_uint(bytes, int_start, int_size)?).ok()?;
        Some((count, data_start))
    }
}

fn decode_bplist00_string_at(bytes: &[u8], obj_off: usize, limit: usize) -> Option<String> {
    let marker = *bytes.get(obj_off)?;
    match marker >> 4 {
        0x5 => {
            let (len, start) = parse_bplist00_count(bytes, obj_off, limit)?;
            let end = start.checked_add(len)?;
            if end > limit {
                return None;
            }
            Some(String::from_utf8_lossy(&bytes[start..end]).into_owned())
        }
        0x6 => {
            let (char_count, start) = parse_bplist00_count(bytes, obj_off, limit)?;
            let byte_len = char_count.checked_mul(2)?;
            let end = start.checked_add(byte_len)?;
            if end > limit {
                return None;
            }
            let units: Vec<u16> = bytes[start..end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| u16::from_be_bytes(pair))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
        _ => None,
    }
}

/// Parses an Apple binary property list (`bplist00`) in pure Rust, decoding its 32-byte trailer,
/// offset table, and all ASCII (`0x5*`) and UTF-16BE (`0x6*`) string objects without `plutil`.
pub fn parse_bplist00_strings(bytes: &[u8]) -> Result<Vec<String>, ToolError> {
    let trailer = parse_bplist00_trailer(bytes)?;
    let mut strings = Vec::new();
    for idx in 0..trailer.num_objects {
        if let Some(obj_off) = bplist00_object_offset(bytes, trailer, idx)
            && let Some(decoded) = decode_bplist00_string_at(bytes, obj_off, trailer.offset_table_offset)
        {
            strings.push(decoded);
        }
    }
    Ok(strings)
}

fn read_bplist00_dict_pairs(
    bytes: &[u8],
    trailer: BplistTrailer,
    obj_idx: usize,
) -> Option<Vec<(usize, usize)>> {
    let obj_off = bplist00_object_offset(bytes, trailer, obj_idx)?;
    let marker = *bytes.get(obj_off)?;
    if (marker >> 4) != 0xd {
        return None;
    }
    let (count, start) = parse_bplist00_count(bytes, obj_off, trailer.offset_table_offset)?;
    let refs_len = count.checked_mul(trailer.object_ref_size)?;
    let vals_start = start.checked_add(refs_len)?;
    let end = vals_start.checked_add(refs_len)?;
    if end > trailer.offset_table_offset {
        return None;
    }
    let mut pairs = Vec::with_capacity(count);
    for i in 0..count {
        let k_pos = start + i * trailer.object_ref_size;
        let v_pos = vals_start + i * trailer.object_ref_size;
        let k_ref = usize::try_from(read_be_uint(bytes, k_pos, trailer.object_ref_size)?).ok()?;
        let v_ref = usize::try_from(read_be_uint(bytes, v_pos, trailer.object_ref_size)?).ok()?;
        pairs.push((k_ref, v_ref));
    }
    Some(pairs)
}

fn read_bplist00_array_refs(
    bytes: &[u8],
    trailer: BplistTrailer,
    obj_idx: usize,
) -> Option<Vec<usize>> {
    let obj_off = bplist00_object_offset(bytes, trailer, obj_idx)?;
    let marker = *bytes.get(obj_off)?;
    if (marker >> 4) != 0xa {
        return None;
    }
    let (count, start) = parse_bplist00_count(bytes, obj_off, trailer.offset_table_offset)?;
    let refs_len = count.checked_mul(trailer.object_ref_size)?;
    if start.checked_add(refs_len)? > trailer.offset_table_offset {
        return None;
    }
    let mut refs = Vec::with_capacity(count);
    for i in 0..count {
        let pos = start + i * trailer.object_ref_size;
        let r = usize::try_from(read_be_uint(bytes, pos, trailer.object_ref_size)?).ok()?;
        refs.push(r);
    }
    Some(refs)
}

fn bplist00_string_by_index(bytes: &[u8], trailer: BplistTrailer, obj_idx: usize) -> Option<String> {
    let obj_off = bplist00_object_offset(bytes, trailer, obj_idx)?;
    decode_bplist00_string_at(bytes, obj_off, trailer.offset_table_offset)
}

fn extract_bplist00_info_metadata(
    bytes: &[u8],
    strings: &[String],
    bundle_id: &mut Option<String>,
    url_schemes: &mut BTreeSet<String>,
    ats_domains: &mut BTreeSet<String>,
) {
    if let Ok(trailer) = parse_bplist00_trailer(bytes)
        && let Some(root_pairs) = read_bplist00_dict_pairs(bytes, trailer, trailer.top_object)
    {
        for (k_ref, v_ref) in root_pairs {
            let Some(key) = bplist00_string_by_index(bytes, trailer, k_ref) else {
                continue;
            };
            if key == "CFBundleIdentifier" && bundle_id.is_none() {
                if let Some(val) = bplist00_string_by_index(bytes, trailer, v_ref)
                    && !val.is_empty()
                {
                    *bundle_id = Some(val);
                }
            } else if key == "CFBundleURLTypes" {
                if let Some(type_refs) = read_bplist00_array_refs(bytes, trailer, v_ref) {
                    for type_ref in type_refs {
                        if let Some(type_pairs) = read_bplist00_dict_pairs(bytes, trailer, type_ref)
                        {
                            for (tk, tv) in type_pairs {
                                if bplist00_string_by_index(bytes, trailer, tk).as_deref()
                                    == Some("CFBundleURLSchemes")
                                    && let Some(scheme_refs) =
                                        read_bplist00_array_refs(bytes, trailer, tv)
                                {
                                    for sref in scheme_refs {
                                        if let Some(s) =
                                            bplist00_string_by_index(bytes, trailer, sref)
                                            && !s.is_empty()
                                        {
                                            url_schemes.insert(s);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else if key == "NSAppTransportSecurity"
                && let Some(ats_pairs) = read_bplist00_dict_pairs(bytes, trailer, v_ref)
            {
                for (ak, av) in ats_pairs {
                    if bplist00_string_by_index(bytes, trailer, ak).as_deref()
                        == Some("NSExceptionDomains")
                        && let Some(domain_pairs) = read_bplist00_dict_pairs(bytes, trailer, av)
                    {
                        for (dk, _) in domain_pairs {
                            if let Some(domain) = bplist00_string_by_index(bytes, trailer, dk)
                                && !domain.is_empty()
                            {
                                ats_domains.insert(domain);
                            }
                        }
                    }
                }
            }
        }
    }

    // Fallback when a minimal bplist00 stores key/value strings without a root dictionary.
    if bundle_id.is_none() {
        for pair in strings.windows(2) {
            if pair[0] == "CFBundleIdentifier" && !pair[1].is_empty() {
                *bundle_id = Some(pair[1].clone());
                break;
            }
        }
    }
}

fn is_executable_on_path(binary: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(binary).is_file())
}

/// Plans an authorized Android debug-build traffic capture using `adb reverse`.
///
/// Strictly enforces `AuthorizedDeep` policy and refuses SSL-pinning bypass or root evasion.
pub fn plan_adb_debug_capture(
    device_serial: Option<&str>,
    listen_port: u16,
    policy: PolicyMode,
) -> Result<DeviceCapturePlan, ToolError> {
    if policy == PolicyMode::CleanRoom {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            "ADB debug capture planning is refused in clean-room mode",
        )
        .with_hint(
            "Only capture traffic from Android debug builds you own or are authorized to inspect; pass --policy authorized-deep",
        ));
    }

    let adb_prefix = match device_serial.map(str::trim).filter(|s| !s.is_empty()) {
        Some(serial) => format!("adb -s {serial}"),
        None => "adb".to_string(),
    };

    Ok(DeviceCapturePlan {
        platform: "android".to_string(),
        tool: "adb".to_string(),
        available: is_executable_on_path("adb"),
        commands: vec![
            format!("{adb_prefix} devices"),
            format!("{adb_prefix} reverse tcp:{listen_port} tcp:{listen_port}"),
            format!("{adb_prefix} shell settings put global http_proxy 127.0.0.1:{listen_port}"),
            format!("{adb_prefix} reverse --remove tcp:{listen_port}"),
        ],
        policy_notes: vec![
            "Debug builds only: configure <debug-overrides> in res/xml/network_security_config.xml to trust user-installed dev CAs.".to_string(),
            "Refused: SSL-pinning bypass, Frida/Xposed runtime hooking, binary patching, and root or Play Integrity evasion are strictly prohibited.".to_string(),
            "Authorized-Deep policy active: capture traffic only from apps and devices you own or have explicit authorization to inspect.".to_string(),
        ],
    })
}

/// Plans an authorized iOS Simulator dev-CA proxy capture using `xcrun simctl`.
///
/// Strictly enforces `AuthorizedDeep` policy and refuses App Attest spoofing or jailbreak techniques.
pub fn plan_ios_simctl_capture(
    udid: Option<&str>,
    listen_port: u16,
    policy: PolicyMode,
) -> Result<DeviceCapturePlan, ToolError> {
    if policy == PolicyMode::CleanRoom {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            "iOS Simulator capture planning is refused in clean-room mode",
        )
        .with_hint(
            "Only capture traffic from iOS Simulator builds you own or are authorized to inspect; pass --policy authorized-deep",
        ));
    }

    let target = udid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("booted");

    Ok(DeviceCapturePlan {
        platform: "ios".to_string(),
        tool: "xcrun".to_string(),
        available: is_executable_on_path("xcrun"),
        commands: vec![
            "xcrun simctl list devices booted".to_string(),
            format!("xcrun simctl keychain {target} add-root-cert /path/to/dev-proxy-ca.pem"),
            format!("networksetup -setwebproxy Wi-Fi 127.0.0.1 {listen_port}"),
            format!("networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 {listen_port}"),
        ],
        policy_notes: vec![
            "Install the local development proxy CA into the iOS Simulator keychain for authorized debug/staging builds only.".to_string(),
            "Refused: App Attest / DeviceCheck spoofing, SSL-pinning bypass, and jailbreak or runtime-hooking techniques are strictly prohibited.".to_string(),
            "Authorized-Deep policy active: capture traffic only from iOS apps you own or have explicit authorization to inspect.".to_string(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cli_anything_ir::{compile_target_to_clispec, validate_clispec};
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;

    fn encode_uleb128(mut value: u32, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn build_synthetic_dex(magic_ver: &[u8], strings: &[&str]) -> Vec<u8> {
        let mut dex = vec![0u8; 112];
        dex[0..4].copy_from_slice(b"dex\n");
        dex[4..7].copy_from_slice(magic_ver);
        dex[7] = 0;
        // header_size = 0x70 (112) at offset 36
        dex[36..40].copy_from_slice(&112u32.to_le_bytes());
        // endian_tag = 0x12345678 at offset 40
        dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());

        let string_ids_off = 112u32;
        dex[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        dex[60..64].copy_from_slice(&string_ids_off.to_le_bytes());

        // Reserve string_ids table (4 bytes per entry).
        let ids_start = dex.len();
        dex.resize(ids_start + strings.len() * 4, 0);

        for (i, s) in strings.iter().enumerate() {
            let data_off = dex.len() as u32;
            let slot = ids_start + i * 4;
            dex[slot..slot + 4].copy_from_slice(&data_off.to_le_bytes());

            let utf16_len = s.encode_utf16().count() as u32;
            encode_uleb128(utf16_len, &mut dex);
            dex.extend_from_slice(s.as_bytes());
            dex.push(0);
        }

        let file_size = dex.len() as u32;
        dex[32..36].copy_from_slice(&file_size.to_le_bytes());
        dex
    }

    fn build_deflate_zip(files: &[(&str, &[u8])], use_data_descriptor: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central_dir = Vec::new();

        for (name, data) in files {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(data).unwrap();
            let compressed = encoder.finish().unwrap();

            let local_offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let comp_len = compressed.len() as u32;
            let uncomp_len = data.len() as u32;
            let flags: u16 = if use_data_descriptor { 0x0008 } else { 0x0000 };

            // Local file header (method = 8 DEFLATE)
            out.extend_from_slice(&SIG_LOCAL_HEADER.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&flags.to_le_bytes()); // general purpose bit flag
            out.extend_from_slice(&8u16.to_le_bytes()); // compression method = DEFLATE
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32
            if use_data_descriptor {
                out.extend_from_slice(&0u32.to_le_bytes()); // comp size in data descriptor
                out.extend_from_slice(&0u32.to_le_bytes()); // uncomp size in data descriptor
            } else {
                out.extend_from_slice(&comp_len.to_le_bytes());
                out.extend_from_slice(&uncomp_len.to_le_bytes());
            }
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&compressed);
            if use_data_descriptor {
                // Optional data descriptor signature + crc + comp + uncomp
                out.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&comp_len.to_le_bytes());
                out.extend_from_slice(&uncomp_len.to_le_bytes());
            }

            // Central Directory header (always carries real comp_len & uncomp_len)
            central_dir.extend_from_slice(&SIG_CD_HEADER.to_le_bytes());
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&flags.to_le_bytes());
            central_dir.extend_from_slice(&8u16.to_le_bytes()); // DEFLATE
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u32.to_le_bytes());
            central_dir.extend_from_slice(&comp_len.to_le_bytes());
            central_dir.extend_from_slice(&uncomp_len.to_le_bytes());
            central_dir.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u32.to_le_bytes());
            central_dir.extend_from_slice(&local_offset.to_le_bytes());
            central_dir.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = central_dir.len() as u32;
        out.extend_from_slice(&central_dir);

        // End of Central Directory (EOCD)
        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn deflate_apk_with_dex_enforces_policy_extracts_endpoints_and_synthesizes_100_clispec() {
        let dex = build_synthetic_dex(
            b"039",
            &[
                "Lcom/acme/mobile/ApiClient;",
                "https://api.acme-mobile.example",
                "https://cdn.acme-mobile.example/v1/assets",
                "/api/v1/items",
                "/api/v2/items",
                "/v1/users/{userId}",
                "/graphql",
                "http://schemas.android.com/apk/res/android",
                "http://www.w3.org/2001/XMLSchema-instance",
                "http://ns.adobe.com/xap/1.0/",
                "https://schemas.xmlsoap.org/soap/envelope/",
                "http://localhost:8080/debug",
            ],
        );
        let manifest_xml = br#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.mobile">
    <application android:networkSecurityConfig="@xml/network_security_config"/>
</manifest>"#;
        let nsc_xml = br#"<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>"#;

        let apk = build_deflate_zip(
            &[
                ("AndroidManifest.xml", manifest_xml),
                ("res/xml/network_security_config.xml", nsc_xml),
                ("classes.dex", &dex),
            ],
            true, // exercise bit-3 data descriptor path
        );

        // 1. CleanRoom must refuse with PolicyDenied
        let denied_inspect =
            inspect_android_apk_bytes("acme.apk", &apk, PolicyMode::CleanRoom).unwrap_err();
        assert_eq!(denied_inspect.kind, ErrorKind::PolicyDenied);

        let denied_synth =
            synthesize_from_apk_bytes("acme-mob", "acme.apk", &apk, PolicyMode::CleanRoom)
                .unwrap_err();
        assert_eq!(denied_synth.kind, ErrorKind::PolicyDenied);

        // 2. AuthorizedDeep extracts all DEX endpoints and filters out schema/localhost URIs
        let report =
            inspect_android_apk_bytes("acme.apk", &apk, PolicyMode::AuthorizedDeep).unwrap();
        assert!(report.has_android_manifest);
        assert!(report.has_network_security_config);
        assert!(
            report
                .endpoints
                .contains(&"https://api.acme-mobile.example".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"https://cdn.acme-mobile.example/v1/assets".to_string())
        );
        assert!(report.endpoints.contains(&"/api/v1/items".to_string()));
        assert!(report.endpoints.contains(&"/api/v2/items".to_string()));
        assert!(report.endpoints.contains(&"/v1/users/{userId}".to_string()));
        assert!(report.endpoints.contains(&"/graphql".to_string()));
        assert!(
            !report
                .endpoints
                .iter()
                .any(|e| e.contains("schemas.android.com")
                    || e.contains("w3.org")
                    || e.contains("ns.adobe.com")
                    || e.contains("xmlsoap.org")
                    || e.contains("localhost"))
        );

        // 3. synthesize_from_apk_bytes produces a 100/100 clispec v0.3 with 0 errors & 0 warnings
        let bundle1 =
            synthesize_from_apk_bytes("acme-mob", "acme.apk", &apk, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(bundle1.target.kind, TargetKind::Android);
        assert_eq!(bundle1.target.policy, PolicyMode::AuthorizedDeep);
        assert_eq!(bundle1.target.base_url, "https://api.acme-mobile.example");
        assert_eq!(
            bundle1.target.extra_origins,
            vec!["https://cdn.acme-mobile.example".to_string()]
        );
        assert!(
            bundle1
                .target
                .unknowns
                .iter()
                .any(|u| u.id == "unk_apk_wire_capture")
        );
        assert!(
            bundle1
                .target
                .unknowns
                .iter()
                .any(|u| u.id == "unk_apk_pinning")
        );
        // Colliding /api/v1/items and /api/v2/items get distinct deterministic command paths
        let cmd_names: BTreeSet<&str> = bundle1
            .target
            .endpoints
            .iter()
            .map(|e| e.command_path.as_str())
            .collect();
        assert_eq!(cmd_names.len(), bundle1.target.endpoints.len());
        assert!(cmd_names.contains("items list"));
        assert!(cmd_names.contains("items-2 list"));

        let clispec = compile_target_to_clispec(&bundle1.target);
        let conf = validate_clispec(&clispec);
        assert!(conf.valid, "clispec findings: {:#?}", conf.findings);
        assert_eq!(conf.score, 100);
        assert_eq!(conf.error_count, 0);
        assert_eq!(conf.warning_count, 0);

        // 4. Determinism: running twice produces 100% byte-identical TargetSpec JSON
        let bundle2 =
            synthesize_from_apk_bytes("acme-mob", "acme.apk", &apk, PolicyMode::AuthorizedDeep)
                .unwrap();
        let json1 = serde_json::to_string_pretty(&bundle1.target).unwrap();
        let json2 = serde_json::to_string_pretty(&bundle2.target).unwrap();
        assert_eq!(json1, json2);
    }

    #[test]
    fn extract_dex_strings_handles_mutf8_and_malformed_headers_safely() {
        let dex = build_synthetic_dex(b"041", &["https://api.v41.example/v1/ping", "/api/v1/sync"]);
        let strings = extract_dex_strings(&dex);
        assert_eq!(
            strings,
            vec![
                "https://api.v41.example/v1/ping".to_string(),
                "/api/v1/sync".to_string()
            ]
        );

        // Malformed / non-DEX input never panics and returns empty
        assert!(extract_dex_strings(b"not a dex file").is_empty());
        let mut huge_count = vec![0u8; 112];
        huge_count[0..8].copy_from_slice(b"dex\n035\0");
        huge_count[56..60].copy_from_slice(&u32::MAX.to_le_bytes());
        huge_count[60..64].copy_from_slice(&112u32.to_le_bytes());
        assert!(extract_dex_strings(&huge_count).is_empty());
    }

    #[test]
    fn deflate_decompression_bomb_is_safely_rejected() {
        // 17 MiB of zeros compresses to ~17 KiB in DEFLATE, exceeding MAX_DECOMPRESSED_ENTRY_BYTES (16 MiB).
        let huge = vec![b'A'; MAX_DECOMPRESSED_ENTRY_BYTES + 1024];
        let apk = build_deflate_zip(&[("assets/bomb.json", &huge)], false);
        let entries = parse_zip_entries("bomb.apk", &apk).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "assets/bomb.json");
        assert!(entries[0].data.is_none());
    }

    #[test]
    fn dex_extracts_retrofit_relative_routes_and_filters_sdk_license_noise() {
        let dex = build_synthetic_dex(
            b"039",
            &[
                // Real Retrofit relative routes (no leading slash) + leading-slash duplicate
                "api/v1/timelines/home",
                "/api/v1/timelines/home",
                "api/v1/announcements/{id}/reactions/{name}",
                "api/v2/filters/{filterId}",
                "oauth/token",
                "v1/status/{id}",
                // Real origins (HTTP should sort behind HTTPS)
                "http://legacy.tusky.app",
                "https://mastodon.social",
                // Real-world SDK / XML / license / code-hosting noise found in compiled APKs
                "http://apache.org/xml/features/disallow-doctype-decl",
                "http://www.apache.org/licenses/LICENSE-2.0",
                "http://xml.org/sax/features/namespaces",
                "https://developer.android.com/guide/topics/media/issues/cleartext-not-permitted",
                "https://issuetracker.google.com/issues/new",
                "https://github.com/square/okhttp/blob/master/LICENSE.txt",
                "https://raw.githubusercontent.com/googlefonts/noto-emoji/main/fonts/Noto.ttf",
                "https://square.github.io/retrofit",
                "https://dummy.placeholder",
            ],
        );
        let apk = build_deflate_zip(
            &[
                ("classes.dex", &dex),
                ("res/drawable/icon.png", b"\x89PNG\r\n\x1a\nfake-png-bytes"),
            ],
            false,
        );

        let report =
            inspect_android_apk_bytes("tusky.apk", &apk, PolicyMode::AuthorizedDeep).unwrap();
        assert!(report.entries.contains(&"res/drawable/icon.png".to_string()));
        assert!(report.endpoints.contains(&"/api/v1/timelines/home".to_string()));
        assert!(
            report
                .endpoints
                .contains(&"/api/v1/announcements/{id}/reactions/{name}".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"/api/v2/filters/{filterId}".to_string())
        );
        assert!(report.endpoints.contains(&"/oauth/token".to_string()));
        assert!(report.endpoints.contains(&"/v1/status/{id}".to_string()));
        assert!(
            !report.endpoints.iter().any(|e| {
                e.contains("apache.org")
                    || e.contains("xml.org")
                    || e.contains("developer.android.com")
                    || e.contains("issuetracker.google.com")
                    || e.contains("github.com")
                    || e.contains("github.io")
                    || e.contains("dummy.placeholder")
            }),
            "unexpected noise endpoints leaked: {:?}",
            report.endpoints
        );

        let bundle =
            synthesize_from_apk_bytes("tusky-test", "tusky.apk", &apk, PolicyMode::AuthorizedDeep)
                .unwrap();
        // HTTPS origin preferred over HTTP origin
        assert_eq!(bundle.target.base_url, "https://mastodon.social");
        assert_eq!(
            bundle.target.extra_origins,
            vec!["http://legacy.tusky.app".to_string()]
        );
        // Deduplicated: /api/v1/timelines/home + 4 other unique routes = 5 endpoints
        assert_eq!(bundle.target.endpoints.len(), 5);
        let reactions = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/api/v1/announcements/{id}/reactions/{name}")
            .expect("multi-param route present");
        let flags: Vec<&str> = reactions.params.iter().map(|p| p.cli_flag.as_str()).collect();
        assert_eq!(flags, vec!["--id", "--name"]);

        let clispec = compile_target_to_clispec(&bundle.target);
        let conf = validate_clispec(&clispec);
        assert!(conf.valid, "clispec findings: {:#?}", conf.findings);
        assert_eq!(conf.score, 100);
        assert_eq!(conf.error_count, 0);
        assert_eq!(conf.warning_count, 0);
    }

    #[test]
    fn inline_path_params_dollar_templates_malformed_braces_and_reserved_flags() {
        let dex = build_synthetic_dex(
            b"039",
            &[
                "https://api.weather.example",
                // Inline path param (observed in breezy-weather: chem-v2-1h-{km}km)
                "v1/timeseries/forecast/chem-v2-1h-{km}km",
                // Kotlin/JS ${param} interpolation syntax
                "https://api.weather.example/api/v1/stations/${stationId}/latest",
                // Reserved global flag collisions ({output}, {version})
                "api/v1/exports/{output}/{version}",
                // Malformed / unbalanced braces must be skipped cleanly
                "api/v1/broken/{unclosed",
                "api/v1/empty/{}",
            ],
        );
        let apk = build_deflate_zip(&[("classes.dex", &dex)], false);

        let bundle =
            synthesize_from_apk_bytes("weather-cli", "weather.apk", &apk, PolicyMode::AuthorizedDeep)
                .unwrap();

        let inline = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/v1/timeseries/forecast/chem-v2-1h-{km}km")
            .expect("inline path param route present");
        let inline_flags: Vec<&str> = inline.params.iter().map(|p| p.cli_flag.as_str()).collect();
        assert_eq!(inline_flags, vec!["--km"]);

        let dollar = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/api/v1/stations/{stationId}/latest")
            .expect("dollar template normalized to {stationId}");
        assert_eq!(dollar.params.len(), 1);
        assert_eq!(dollar.params[0].cli_flag, "--stationid");

        let reserved = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/api/v1/exports/{output}/{version}")
            .expect("reserved flag route present");
        let reserved_flags: Vec<&str> = reserved.params.iter().map(|p| p.cli_flag.as_str()).collect();
        assert_eq!(reserved_flags, vec!["--param-output", "--param-version"]);

        assert!(
            !bundle
                .target
                .endpoints
                .iter()
                .any(|e| e.path_template.contains("broken") || e.path_template.contains("empty"))
        );

        let clispec = compile_target_to_clispec(&bundle.target);
        let conf = validate_clispec(&clispec);
        assert!(conf.valid, "clispec findings: {:#?}", conf.findings);
        assert_eq!(conf.score, 100);
        assert_eq!(conf.error_count, 0);
        assert_eq!(conf.warning_count, 0);
    }

    #[test]
    fn multidex_filters_brotli_dictionary_aboutlibraries_protobuf_and_invalid_hosts() {
        // Simulate a 4 KiB Brotli static dictionary string embedded in classes.dex
        let mut brotli_dict = "http://.csshttp://accordinghttp://www.style".to_string();
        brotli_dict.push_str(&"dictionaryword".repeat(300));
        let dex1 = build_synthetic_dex(
            b"039",
            &[
                &brotli_dict,
                "http://.css",
                "http://according",
                "http://www.",
                "http://www-",
                "http://www.a",
                "http://site_name/foo",
                "http://javax.xml.XMLConstants/property/accessExternalDTD",
                "http://dashif.org/guidelines/last-segment-number",
                "http://schemas.microsoft.com/DRM/2007/03/protocols/AcquireLicense",
                "https://goo.gle/compose-feedback",
                "https://youtrack.jetbrains.com/issue/KT-55980",
            ],
        );
        let dex2 = build_synthetic_dex(
            b"039",
            &[
                "https://api-v2.media.example/search/tracks",
                "api/v1/videos",
            ],
        );
        let aboutlibraries = br#"{"libraries":[{"uniqueId":"androidx.activity:activity","artifactVersion":"1.10.1","website":"https://acra.ch/docs","developers":[{"name":"AOSP"}]}]}"#;
        let proto = b"// See https://google.aip.dev/134 and https://cloud.google.com/apis/design/glossary\nsyntax = \"proto3\";";
        let license = b"Mozilla Public License 2.0 https://mozilla.org/MPL/2.0/";

        let apk = build_deflate_zip(
            &[
                ("classes.dex", &dex1),
                ("classes2.dex", &dex2),
                ("res/M7.json", aboutlibraries),
                ("google/protobuf/field_mask.proto", proto),
                ("META-INF/androidx/core/LICENSE.txt", license),
            ],
            false,
        );

        let report =
            inspect_android_apk_bytes("multi.apk", &apk, PolicyMode::AuthorizedDeep).unwrap();
        // Proto file is still recorded in report.proto_files even though skipped for URL noise
        assert_eq!(
            report.proto_files,
            vec!["google/protobuf/field_mask.proto".to_string()]
        );
        // Only the real API endpoints from classes2.dex survive
        assert_eq!(
            report.endpoints,
            vec![
                "/api/v1/videos".to_string(),
                "https://api-v2.media.example/search/tracks".to_string(),
            ]
        );
    }

    #[test]
    fn offline_zero_endpoint_and_bare_origin_apks_behave_cleanly() {
        // 1. Truly zero-endpoint offline APK (only noise + AboutLibraries)
        let dex_empty = build_synthetic_dex(
            b"039",
            &[
                "Lcom/offline/app/Vault;",
                "http://schemas.android.com/apk/res/android",
                "http://xmlpull.org/v1/doc/features.html#process-namespaces",
            ],
        );
        let about = br#"{"libraries":[{"uniqueId":"com.example:lib","artifactVersion":"1.0","website":"https://junit.org"}]}"#;
        let apk_zero = build_deflate_zip(
            &[("classes.dex", &dex_empty), ("res/M7.json", about)],
            false,
        );

        let report =
            inspect_android_apk_bytes("offline.apk", &apk_zero, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert!(report.endpoints.is_empty());
        let err =
            synthesize_from_apk_bytes("offline-cli", "offline.apk", &apk_zero, PolicyMode::AuthorizedDeep)
                .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Usage);

        // 2. Offline APK with only a bare author homepage origin (no API paths)
        let dex_bare = build_synthetic_dex(b"039", &["https://beem.dev/"]);
        let apk_bare = build_deflate_zip(&[("classes.dex", &dex_bare)], false);
        let bundle =
            synthesize_from_apk_bytes("aegis-cli", "aegis.apk", &apk_bare, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(bundle.target.base_url, "https://beem.dev");
        assert_eq!(bundle.target.endpoints.len(), 1);
        assert_eq!(bundle.target.endpoints[0].path_template, "/");
        let conf = validate_clispec(&compile_target_to_clispec(&bundle.target));
        assert_eq!(conf.score, 100);
        assert_eq!(conf.error_count, 0);
        assert_eq!(conf.warning_count, 0);
    }

    fn push_bplist_ascii(buf: &mut Vec<u8>, offsets: &mut Vec<u32>, s: &str) -> u8 {
        let idx = offsets.len() as u8;
        offsets.push(buf.len() as u32);
        let len = s.len();
        if len < 15 {
            buf.push(0x50 | (len as u8));
        } else {
            buf.push(0x5f);
            buf.push(0x10); // 1-byte int
            buf.push(len as u8);
        }
        buf.extend_from_slice(s.as_bytes());
        idx
    }

    fn build_synthetic_info_bplist00(bundle_id: &str, url_scheme: &str, ats_domain: &str) -> Vec<u8> {
        let mut buf = b"bplist00".to_vec();
        let mut offsets: Vec<u32> = Vec::new();

        // Reserve object 0 = root dict placeholder? No, we can put root dict as last object!
        let k_bid = push_bplist_ascii(&mut buf, &mut offsets, "CFBundleIdentifier");
        let v_bid = push_bplist_ascii(&mut buf, &mut offsets, bundle_id);
        let k_url_types = push_bplist_ascii(&mut buf, &mut offsets, "CFBundleURLTypes");
        let k_url_schemes = push_bplist_ascii(&mut buf, &mut offsets, "CFBundleURLSchemes");
        let v_scheme = push_bplist_ascii(&mut buf, &mut offsets, url_scheme);
        let k_ats = push_bplist_ascii(&mut buf, &mut offsets, "NSAppTransportSecurity");
        let k_exc = push_bplist_ascii(&mut buf, &mut offsets, "NSExceptionDomains");
        let k_dom = push_bplist_ascii(&mut buf, &mut offsets, ats_domain);

        // Array of schemes: [v_scheme]
        let schemes_arr = offsets.len() as u8;
        offsets.push(buf.len() as u32);
        buf.push(0xa1);
        buf.push(v_scheme);

        // Dict { CFBundleURLSchemes: schemes_arr }
        let url_type_dict = offsets.len() as u8;
        offsets.push(buf.len() as u32);
        buf.push(0xd1);
        buf.push(k_url_schemes);
        buf.push(schemes_arr);

        // Array [url_type_dict]
        let url_types_arr = offsets.len() as u8;
        offsets.push(buf.len() as u32);
        buf.push(0xa1);
        buf.push(url_type_dict);

        // Empty dict for ATS domain value
        let empty_dict = offsets.len() as u8;
        offsets.push(buf.len() as u32);
        buf.push(0xd0);

        // Dict { ats_domain: empty_dict }
        let exc_dict = offsets.len() as u8;
        offsets.push(buf.len() as u32);
        buf.push(0xd1);
        buf.push(k_dom);
        buf.push(empty_dict);

        // Dict { NSExceptionDomains: exc_dict }
        let ats_dict = offsets.len() as u8;
        offsets.push(buf.len() as u32);
        buf.push(0xd1);
        buf.push(k_exc);
        buf.push(exc_dict);

        // Root dict { CFBundleIdentifier, CFBundleURLTypes, NSAppTransportSecurity }
        let root_idx = offsets.len() as u64;
        offsets.push(buf.len() as u32);
        buf.push(0xd3);
        buf.extend_from_slice(&[k_bid, k_url_types, k_ats]);
        buf.extend_from_slice(&[v_bid, url_types_arr, ats_dict]);

        let offset_table_offset = buf.len() as u64;
        for off in &offsets {
            buf.extend_from_slice(&off.to_be_bytes());
        }

        // 32-byte bplist00 trailer
        buf.extend_from_slice(&[0u8; 6]);
        buf.push(4); // offset_int_size = 4
        buf.push(1); // object_ref_size = 1
        buf.extend_from_slice(&(offsets.len() as u64).to_be_bytes());
        buf.extend_from_slice(&root_idx.to_be_bytes());
        buf.extend_from_slice(&offset_table_offset.to_be_bytes());
        buf
    }

    #[test]
    fn deflate_ipa_with_bplist_and_macho_synthesizes_100_clispec_and_enforces_policy() {
        let info_bplist = build_synthetic_info_bplist00(
            "com.acme.ios.demo",
            "acmedemo",
            "ats.acme-ios.example",
        );

        // Synthetic 64-bit little-endian Mach-O binary (0xcffaedfe) with NUL-delimited C strings
        let mut macho = vec![0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00, 0x00, 0x00];
        for s in [
            "https://api.acme-ios.example/v1/feed",
            "/api/v2/users/{userId}",
            "/rest/v1/catalog",
            "/api/v1/schema",
            "/graphql",
            // Noise that must be filtered out:
            "http://ocsp.apple.com/ocsp03-wwdrg303",
            "http://certs.apple.com/wwdrg3.der",
            "https://docs.rs/getrandom",
            "http://json-schema.org/schema",
            "http://not-a-host",
        ] {
            macho.extend_from_slice(s.as_bytes());
            macho.push(0);
        }

        let ipa = build_deflate_zip(
            &[
                ("Payload/DemoApp.app/Info.plist", &info_bplist),
                ("Payload/DemoApp.app/DemoApp", &macho),
                ("Payload/DemoApp.app/PkgInfo", b"APPL????"),
            ],
            true,
        );

        // 1. CleanRoom must refuse both inspect and synthesize
        assert_eq!(
            inspect_ios_ipa_bytes("demo.ipa", &ipa, PolicyMode::CleanRoom)
                .unwrap_err()
                .kind,
            ErrorKind::PolicyDenied
        );
        assert_eq!(
            synthesize_from_ipa_bytes("demo-ios", "demo.ipa", &ipa, PolicyMode::CleanRoom)
                .unwrap_err()
                .kind,
            ErrorKind::PolicyDenied
        );

        // 2. AuthorizedDeep extracts binary Info.plist metadata + Mach-O API endpoints and filters noise
        let report = inspect_ios_ipa_bytes("demo.ipa", &ipa, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.bundle_id.as_deref(), Some("com.acme.ios.demo"));
        assert_eq!(report.url_schemes, vec!["acmedemo".to_string()]);
        assert_eq!(report.ats_domains, vec!["ats.acme-ios.example".to_string()]);
        assert!(
            report
                .endpoints
                .contains(&"https://api.acme-ios.example/v1/feed".to_string())
        );
        assert!(report.endpoints.contains(&"/api/v2/users/{userId}".to_string()));
        assert!(report.endpoints.contains(&"/rest/v1/catalog".to_string()));
        assert!(report.endpoints.contains(&"/api/v1/schema".to_string()));
        assert!(report.endpoints.contains(&"/graphql".to_string()));
        assert!(
            !report.endpoints.iter().any(|e| {
                e.contains("ocsp.apple.com")
                    || e.contains("certs.apple.com")
                    || e.contains("docs.rs")
                    || e.contains("json-schema.org")
                    || e.contains("not-a-host")
            }),
            "unexpected noise leaked from Mach-O scan: {:?}",
            report.endpoints
        );

        // 3. synthesize_from_ipa_bytes produces TargetKind::Ios, SourceKind::IpaPlist, 100/100 clispec
        let bundle1 =
            synthesize_from_ipa_bytes("demo-ios", "demo.ipa", &ipa, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(bundle1.target.kind, TargetKind::Ios);
        assert_eq!(bundle1.target.policy, PolicyMode::AuthorizedDeep);
        assert_eq!(bundle1.target.base_url, "https://api.acme-ios.example");
        assert!(
            bundle1
                .target
                .extra_origins
                .contains(&"https://ats.acme-ios.example".to_string())
        );
        let ledger_jsonl = bundle1.ledger.to_jsonl().unwrap();
        assert!(!ledger_jsonl.is_empty());
        assert!(
            ledger_jsonl
                .lines()
                .all(|line| line.contains("\"source_kind\":\"ipa_plist\"")),
            "expected all ledger records to have source_kind=ipa_plist: {ledger_jsonl}"
        );
        assert!(
            bundle1
                .target
                .unknowns
                .iter()
                .any(|u| u.id == "unk_ipa_wire_capture")
        );
        assert!(
            bundle1
                .target
                .unknowns
                .iter()
                .any(|u| u.id == "unk_ipa_ats_domains")
        );

        // Reserved top-level built-in `schema` is prefixed to `api-schema` so it is never shadowed
        let cmds: BTreeSet<&str> = bundle1
            .target
            .endpoints
            .iter()
            .map(|e| e.command_path.as_str())
            .collect();
        assert_eq!(cmds.len(), bundle1.target.endpoints.len());
        assert!(cmds.contains("api-schema list"));
        assert!(!cmds.contains("schema list"));

        let clispec = compile_target_to_clispec(&bundle1.target);
        let conf = validate_clispec(&clispec);
        assert!(conf.valid, "clispec findings: {:#?}", conf.findings);
        assert_eq!(conf.score, 100);
        assert_eq!(conf.error_count, 0);
        assert_eq!(conf.warning_count, 0);

        // 4. Determinism: byte-identical TargetSpec JSON across two runs
        let bundle2 =
            synthesize_from_ipa_bytes("demo-ios", "demo.ipa", &ipa, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(
            serde_json::to_string_pretty(&bundle1.target).unwrap(),
            serde_json::to_string_pretty(&bundle2.target).unwrap()
        );
    }

    #[test]
    fn dex_extracts_parameterized_rest_templates_and_filters_real_world_sdk_noise() {
        let dex = build_synthetic_dex(
            b"039",
            &[
                "https://media.acme-tv.example",
                "/Items/{itemId}/PlaybackInfo",
                "/Audio/{itemId}/universal",
                "/Videos/{itemId}/stream.{container}",
                // Regex pattern & SDK/doc noise must be filtered
                "/([a-f0-9]{32}|[a-f0-9-]{36})/",
                "https://crbug.com/3610053",
                "http://dev.w3.org/csswg/css-color",
                "http://unlicense.org",
                "https://default.url",
                "https://kotl.in/issue",
                "https://r.android.com/redirect",
                "https://docs.sentry.io/platforms/android/",
            ],
        );
        let apk = build_deflate_zip(&[("classes.dex", &dex)], false);

        let bundle =
            synthesize_from_apk_bytes("media-cli", "media.apk", &apk, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(bundle.target.base_url, "https://media.acme-tv.example");
        assert!(bundle.target.extra_origins.is_empty());

        let paths: BTreeSet<&str> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| e.path_template.as_str())
            .collect();
        assert!(paths.contains("/Items/{itemId}/PlaybackInfo"));
        assert!(paths.contains("/Audio/{itemId}/universal"));
        assert!(paths.contains("/Videos/{itemId}/stream.{container}"));
        assert_eq!(paths.len(), 3);

        let conf = validate_clispec(&compile_target_to_clispec(&bundle.target));
        assert_eq!(conf.score, 100);
        assert_eq!(conf.error_count, 0);
        assert_eq!(conf.warning_count, 0);
    }

    fn build_synthetic_hermes_hbc(version: u32, strings: &[&str]) -> Vec<u8> {
        let mut storage = Vec::new();
        let mut small_entries: Vec<u32> = Vec::with_capacity(strings.len());
        let mut overflow_entries: Vec<(u32, u32)> = Vec::new();

        for s in strings {
            let off = storage.len() as u32;
            let raw = s.as_bytes();
            storage.extend_from_slice(raw);
            if raw.len() < 0xff && off < (1 << 23) {
                let packed = ((raw.len() as u32) << 24) | ((off & 0x7f_ffff) << 1);
                small_entries.push(packed);
            } else {
                let ov_idx = overflow_entries.len() as u32;
                overflow_entries.push((off, raw.len() as u32));
                let packed = (0xffu32 << 24) | ((ov_idx & 0x7f_ffff) << 1);
                small_entries.push(packed);
            }
        }

        let mut buf = vec![0u8; 128];
        buf[0..8].copy_from_slice(&HERMES_BYTECODE_MAGIC);
        buf[8..12].copy_from_slice(&version.to_le_bytes());
        // functionCount = 0, stringKindCount = 0, identifierCount = 0
        buf[52..56].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        buf[56..60].copy_from_slice(&(overflow_entries.len() as u32).to_le_bytes());
        buf[60..64].copy_from_slice(&(storage.len() as u32).to_le_bytes());

        for entry in small_entries {
            buf.extend_from_slice(&entry.to_le_bytes());
        }
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
        for (off, len) in overflow_entries {
            buf.extend_from_slice(&off.to_le_bytes());
            buf.extend_from_slice(&len.to_le_bytes());
        }
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
        buf.extend_from_slice(&storage);

        let total_len = buf.len() as u32;
        buf[32..36].copy_from_slice(&total_len.to_le_bytes());
        buf
    }

    #[test]
    fn flutter_multi_abi_libapp_elf_selects_arm64_and_filters_dart_and_so_noise() {
        let mut arm64_elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        for s in [
            "https://photos.acme-flutter.example/v1/feed",
            "/api/v2/albums",
            "/assets/{id}/edits",
            "package:flutter/src/widgets/framework.dart",
            "package:openapi/api/assets_api.dart",
            "dart:async",
            "https://api.flutter.dev/flutter/material/Scaffold/of.html",
            "https://docs.flutter.dev/release/breaking-changes",
            "https://pub.dev/packages/http",
            "http://schemas.android.com/apk/res/android",
        ] {
            arm64_elf.push(0);
            arm64_elf.extend_from_slice(s.as_bytes());
            arm64_elf.push(0);
        }

        let mut x86_elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        x86_elf.push(0);
        x86_elf.extend_from_slice(b"https://x86-only.acme.example/api/v1/wrong-abi");
        x86_elf.push(0);

        let mut libflutter_elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        libflutter_elf.push(0);
        libflutter_elf.extend_from_slice(b"https://libflutter-decoy.acme.example/api/v1/ignored");
        libflutter_elf.push(0);

        let apk = build_deflate_zip(
            &[
                ("lib/x86_64/libapp.so", &x86_elf),
                ("lib/arm64-v8a/libapp.so", &arm64_elf),
                ("lib/arm64-v8a/libflutter.so", &libflutter_elf),
            ],
            false,
        );

        assert_eq!(
            inspect_android_apk_bytes("flutter.apk", &apk, PolicyMode::CleanRoom)
                .unwrap_err()
                .kind,
            ErrorKind::PolicyDenied
        );

        let report =
            inspect_android_apk_bytes("flutter.apk", &apk, PolicyMode::AuthorizedDeep).unwrap();
        assert!(
            report
                .endpoints
                .contains(&"https://photos.acme-flutter.example/v1/feed".to_string())
        );
        assert!(report.endpoints.contains(&"/api/v2/albums".to_string()));
        assert!(report.endpoints.contains(&"/assets/{id}/edits".to_string()));
        assert!(
            !report.endpoints.iter().any(|e| {
                e.contains("x86-only.acme.example")
                    || e.contains("libflutter-decoy.acme.example")
                    || e.contains("flutter.dev")
                    || e.contains("pub.dev")
                    || e.contains("package:")
                    || e.contains("dart:")
            }),
            "unexpected ABI/noise endpoints leaked: {:?}",
            report.endpoints
        );

        let bundle1 = synthesize_from_apk_bytes(
            "flutter-cli",
            "flutter.apk",
            &apk,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(bundle1.target.base_url, "https://photos.acme-flutter.example");
        let conf = validate_clispec(&compile_target_to_clispec(&bundle1.target));
        assert!(conf.valid, "clispec findings: {:#?}", conf.findings);
        assert_eq!(conf.score, 100);
        assert_eq!(conf.error_count, 0);
        assert_eq!(conf.warning_count, 0);

        let bundle2 = synthesize_from_apk_bytes(
            "flutter-cli",
            "flutter.apk",
            &apk,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_string_pretty(&bundle1.target).unwrap(),
            serde_json::to_string_pretty(&bundle2.target).unwrap()
        );
    }

    #[test]
    fn react_native_hermes_bytecode_and_plain_js_bundles_extract_cleanly() {
        // 1. Hermes HBC v98 bundle with packed adjacent strings (no NUL terminators)
        let hbc = build_synthetic_hermes_hbc(
            98,
            &[
                "https://chat.acme-rn.example/api/v1/info",
                "/api/v1/rooms.upload",
                "The", // adjacent to /api/v1/rooms.upload in Hermes storage without NUL
                "/api/v1/settings.public",
                "/graphql",
                "https://reactnavigation.org/docs/setup",
                "https://docs.expo.dev/versions/latest/sdk/notifications/",
                "https://docs.swmansion.com/react-native-reanimated/docs/fundamentals",
                "https://notify.bugsnag.com/v1/events",
            ],
        );
        let hbc_apk = build_deflate_zip(&[("assets/index.android.bundle", &hbc)], false);

        let hbc_report =
            inspect_android_apk_bytes("rn-hermes.apk", &hbc_apk, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert!(
            hbc_report
                .endpoints
                .contains(&"https://chat.acme-rn.example/api/v1/info".to_string())
        );
        assert!(
            hbc_report
                .endpoints
                .contains(&"/api/v1/rooms.upload".to_string())
        );
        assert!(
            !hbc_report
                .endpoints
                .iter()
                .any(|e| e.contains("rooms.uploadThe")),
            "Hermes string boundary bleed detected: {:?}",
            hbc_report.endpoints
        );
        assert!(
            hbc_report
                .endpoints
                .contains(&"/api/v1/settings.public".to_string())
        );
        assert!(hbc_report.endpoints.contains(&"/graphql".to_string()));
        assert!(
            !hbc_report.endpoints.iter().any(|e| {
                e.contains("reactnavigation.org")
                    || e.contains("docs.expo.dev")
                    || e.contains("docs.swmansion.com")
                    || e.contains("bugsnag.com")
            }),
            "unexpected RN SDK noise leaked: {:?}",
            hbc_report.endpoints
        );

        let hbc_bundle = synthesize_from_apk_bytes(
            "rn-hermes-cli",
            "rn-hermes.apk",
            &hbc_apk,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(hbc_bundle.target.base_url, "https://chat.acme-rn.example");
        let hbc_conf = validate_clispec(&compile_target_to_clispec(&hbc_bundle.target));
        assert!(hbc_conf.valid, "clispec findings: {:#?}", hbc_conf.findings);
        assert_eq!(hbc_conf.score, 100);
        assert_eq!(hbc_conf.error_count, 0);
        assert_eq!(hbc_conf.warning_count, 0);

        // 2. Plain JS React Native bundle
        let js_bundle = br#"
            const BASE = "https://api.acme-js.example/v1/messages";
            fetch("/api/v2/channels/{channelId}");
            const DOC = "https://react.dev/errors/123";
        "#;
        let js_apk = build_deflate_zip(&[("assets/index.android.bundle", js_bundle)], false);
        let js_bundle_spec = synthesize_from_apk_bytes(
            "rn-js-cli",
            "rn-js.apk",
            &js_apk,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(js_bundle_spec.target.base_url, "https://api.acme-js.example");
        let js_paths: BTreeSet<&str> = js_bundle_spec
            .target
            .endpoints
            .iter()
            .map(|e| e.path_template.as_str())
            .collect();
        assert!(js_paths.contains("/v1/messages"));
        assert!(js_paths.contains("/api/v2/channels/{channelId}"));
        let js_conf = validate_clispec(&compile_target_to_clispec(&js_bundle_spec.target));
        assert_eq!(js_conf.score, 100);
        assert_eq!(js_conf.error_count, 0);
        assert_eq!(js_conf.warning_count, 0);
    }

    #[test]
    fn mobile_filters_pseudo_tlds_tarballs_and_social_donation_hosts() {
        let dex = build_synthetic_dex(
            b"039",
            &[
                "https://api.tusky.app/api/v1/timelines/home",
                // Malformed pseudo-TLDs
                "http://www.css",
                "http://www.hortcut",
                "http://www.icon",
                "http://www.language",
                "http://www.style",
                "http://www.years",
                "https://tuf-repo-cdn.sigstore.deverror",
                // Archive / tarball downloads
                "https://downloads.tusky.app/spice-gtk-0.36.tar.bz2",
                "https://downloads.tusky.app/libgcrypt-1.8.4.tar.gz",
                "https://downloads.tusky.app/bundle.tgz",
                "https://downloads.tusky.app/release.zip",
                "https://downloads.tusky.app/installer.dmg",
                // Social / donation / example / docs / telemetry hosts
                "https://liberapay.com/fossify",
                "https://opencollective.com/fossify",
                "https://paypal.me/fossify",
                "https://patreon.com/fossify",
                "https://ko-fi.com/aidoku",
                "https://discord.gg/9u8cc5zk3s",
                "https://t.me/fossify",
                "https://www.reddit.com/r/fossify",
                "https://twitter.com/aidoku",
                "https://instagram.com/aidoku",
                "https://threads.net/@aidoku",
                "https://stackoverflow.com/questions/42",
                "https://example.com/api/v1/test",
                "https://home.example.com:8123/api/v1/states",
                "https://example.org/test",
                "https://choosealicense.com/licenses/gpl-3.0",
                "https://unlicense.org/",
                "https://lwn.net/Articles/123",
                "http://some.tld/path",
                "https://in.appcenter.ms/logs",
                "https://cdn.jsdelivr.net/npm/lib",
                "https://openfontlicense.org/",
                "https://www.google-analytics.com/collect",
                "https://metrics.cleaninsights.org/ci",
                "https://ftp.gnome.org/pub/GNOME/sources/lib.tar.xz",
                "https://download.qemu.org/qemu.tar.bz2",
                "https://www.gnupg.org/ftp/gcrypt/libgcrypt.tar.gz",
                "https://codemirror.net/",
                "https://momentjs.com/",
                "https://unicode.org/",
            ],
        );
        let apk = build_deflate_zip(&[("classes.dex", &dex)], false);
        let report =
            inspect_android_apk_bytes("clean-mobile.apk", &apk, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(
            report.endpoints,
            vec!["https://api.tusky.app/api/v1/timelines/home".to_string()]
        );
    }

    #[test]
    fn mobile_infers_http_methods_and_oauth2_bearer_auth_flows() {
        // 1. Android APK with OAuth2 endpoints + POST / PATCH / DELETE / GET action routes
        let dex = build_synthetic_dex(
            b"039",
            &[
                "https://mastodon.social",
                "oauth/authorize",
                "oauth/token",
                "api/v1/accounts/{id}/block",
                "api/v1/accounts/{id}/follow",
                "api/v1/accounts/update_credentials",
                "api/v1/tokens/revoke",
                "api/v1/items/{id}/delete",
                "api/v1/verify-email",
                "api/v1/timelines/home",
            ],
        );
        let apk = build_deflate_zip(&[("classes.dex", &dex)], false);
        let apk_bundle = synthesize_from_apk_bytes(
            "tusky-cli",
            "tusky.apk",
            &apk,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();

        assert_eq!(
            apk_bundle.target.auth,
            AuthFlow::OAuth2Pkce {
                authorize_url: "https://mastodon.social/oauth/authorize".to_string(),
                token_url: "https://mastodon.social/oauth/token".to_string(),
                scopes: Vec::new(),
            }
        );

        let by_path = |p: &str| {
            apk_bundle
                .target
                .endpoints
                .iter()
                .find(|e| e.path_template == p)
                .unwrap_or_else(|| panic!("missing endpoint {p}"))
        };
        assert_eq!(by_path("/api/v1/accounts/{id}/block").method, "POST");
        assert_eq!(by_path("/api/v1/accounts/{id}/follow").method, "POST");
        assert_eq!(by_path("/api/v1/verify-email").method, "POST");
        assert_eq!(
            by_path("/api/v1/accounts/update_credentials").method,
            "PATCH"
        );
        assert_eq!(by_path("/api/v1/tokens/revoke").method, "DELETE");
        assert!(by_path("/api/v1/tokens/revoke").destructive);
        assert_eq!(by_path("/api/v1/items/{id}/delete").method, "DELETE");
        assert!(by_path("/api/v1/items/{id}/delete").destructive);
        assert_eq!(by_path("/api/v1/timelines/home").method, "GET");

        let apk_conf = validate_clispec(&compile_target_to_clispec(&apk_bundle.target));
        assert!(apk_conf.valid, "clispec findings: {:#?}", apk_conf.findings);
        assert_eq!(apk_conf.score, 100);

        // 2. iOS IPA with /auth/login + PUT / POST / DELETE action routes -> BearerToken auth
        let plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>app.aidoku.Aidoku</string>
</dict></plist>"#;
        let mut macho = vec![0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0];
        macho.extend_from_slice(
            b"\0https://api.aidoku.app/api/v1/auth/login\0\
            /api/v1/authenticate\0\
            /api/v1/files/upload\0\
            /api/v1/items/put\0\
            /api/v1/sessions/remove\0",
        );
        let ipa = build_deflate_zip(
            &[
                ("Payload/Aidoku.app/Info.plist", plist),
                ("Payload/Aidoku.app/Aidoku", &macho),
            ],
            false,
        );
        let ipa_bundle = synthesize_from_ipa_bytes(
            "aidoku-cli",
            "Aidoku.ipa",
            &ipa,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();

        assert_eq!(
            ipa_bundle.target.auth,
            AuthFlow::BearerToken {
                env_var: "AIDOKU_CLI_TOKEN".to_string(),
                refresh_url: None,
            }
        );

        let ipa_by_path = |p: &str| {
            ipa_bundle
                .target
                .endpoints
                .iter()
                .find(|e| e.path_template == p)
                .unwrap_or_else(|| panic!("missing endpoint {p}"))
        };
        assert_eq!(ipa_by_path("/api/v1/auth/login").method, "POST");
        assert_eq!(ipa_by_path("/api/v1/authenticate").method, "POST");
        assert_eq!(ipa_by_path("/api/v1/files/upload").method, "POST");
        assert_eq!(ipa_by_path("/api/v1/items/put").method, "PUT");
        assert_eq!(ipa_by_path("/api/v1/sessions/remove").method, "DELETE");
        assert!(ipa_by_path("/api/v1/sessions/remove").destructive);

        let ipa_conf = validate_clispec(&compile_target_to_clispec(&ipa_bundle.target));
        assert!(ipa_conf.valid, "clispec findings: {:#?}", ipa_conf.findings);
        assert_eq!(ipa_conf.score, 100);
    }

    fn encode_utf16le(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    /// Minimal LZ4 literal-only block encoder for constructing valid `XALZ` test fixtures.
    fn build_synthetic_xalz(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"XALZ");
        out.extend_from_slice(&0u32.to_le_bytes()); // descriptor index
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        // Single LZ4 sequence: literal-only token
        if payload.len() < 15 {
            out.push((payload.len() as u8) << 4);
        } else {
            out.push(0xf0);
            let mut rem = payload.len() - 15;
            while rem >= 255 {
                out.push(255);
                rem -= 255;
            }
            out.push(rem as u8);
        }
        out.extend_from_slice(payload);
        out
    }

    fn build_synthetic_xaba(assemblies: &[&[u8]]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"XABA");
        buf.extend_from_slice(&1u32.to_le_bytes()); // version
        buf.extend_from_slice(&(assemblies.len() as u32).to_le_bytes()); // local_entry_count
        buf.extend_from_slice(&(assemblies.len() as u32).to_le_bytes()); // global_entry_count
        buf.extend_from_slice(&0u32.to_le_bytes()); // store_id

        let desc_table_start = buf.len();
        buf.resize(desc_table_start + assemblies.len() * 24, 0);

        for (idx, asm) in assemblies.iter().enumerate() {
            let off = buf.len() as u32;
            let size = asm.len() as u32;
            let d = desc_table_start + idx * 24;
            buf[d..d + 4].copy_from_slice(&off.to_le_bytes());
            buf[d + 4..d + 8].copy_from_slice(&size.to_le_bytes());
            buf.extend_from_slice(asm);
        }
        buf
    }

    #[test]
    fn primary_mobile_binary_exceeds_16mib_while_generic_text_remains_capped() {
        assert_eq!(MAX_DECOMPRESSED_ENTRY_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_PRIMARY_BINARY_ENTRY_BYTES, 128 * 1024 * 1024);

        // Place an endpoint past 16 MiB inside a Flutter libapp.so (16 MiB + 1 KiB of zeros)
        let mut large_libapp = vec![0u8; MAX_DECOMPRESSED_ENTRY_BYTES + 1024];
        large_libapp[0..4].copy_from_slice(b"\x7fELF");
        let marker = b"https://large-bin.acme.example/api/v1/past16m";
        let tail_start = MAX_DECOMPRESSED_ENTRY_BYTES + 128;
        large_libapp[tail_start..tail_start + marker.len()].copy_from_slice(marker);

        let apk = build_deflate_zip(&[("lib/arm64-v8a/libapp.so", &large_libapp)], false);
        let report =
            inspect_android_apk_bytes("large-flutter.apk", &apk, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert!(
            report
                .endpoints
                .contains(&"https://large-bin.acme.example/api/v1/past16m".to_string()),
            "expected endpoint past 16 MiB to be extracted from libapp.so: {:?}",
            report.endpoints
        );
    }

    #[test]
    fn root_level_app_ipa_scans_main_jsbundle_and_flutter_app_framework() {
        let info_plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.mattermost.rn</string>
</dict></plist>"#;

        let hbc = build_synthetic_hermes_hbc(
            98,
            &[
                "https://community.mattermost.example/api/v4/users/me",
                "/api/v4/channels/{channel_id}/posts",
            ],
        );

        let mut app_fw_macho = vec![0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0];
        app_fw_macho.extend_from_slice(
            b"\0https://flutter-ios.acme.example/api/v2/timeline\0package:flutter/widgets.dart\0",
        );

        // Root-level `Mattermost.app/` layout (no `Payload/` prefix)
        let ipa = build_deflate_zip(
            &[
                ("Mattermost.app/Info.plist", info_plist),
                ("Mattermost.app/main.jsbundle", &hbc),
                ("Mattermost.app/Frameworks/App.framework/App", &app_fw_macho),
            ],
            false,
        );

        let report =
            inspect_ios_ipa_bytes("mattermost.ipa", &ipa, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.bundle_id.as_deref(), Some("com.mattermost.rn"));
        assert!(
            report
                .endpoints
                .contains(&"https://community.mattermost.example/api/v4/users/me".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"/api/v4/channels/{channel_id}/posts".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"https://flutter-ios.acme.example/api/v2/timeline".to_string())
        );
        assert!(!report.endpoints.iter().any(|e| e.contains("package:")));

        let bundle = synthesize_from_ipa_bytes(
            "mattermost-cli",
            "mattermost.ipa",
            &ipa,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        let conf = validate_clispec(&compile_target_to_clispec(&bundle.target));
        assert!(conf.valid, "clispec findings: {:#?}", conf.findings);
        assert_eq!(conf.score, 100);
    }

    #[test]
    fn xamarin_xaba_xalz_elf_wrapper_and_loose_dll_extract_utf8_and_utf16le_strings() {
        // 1. Uncompressed .NET DLL with UTF-8 (#Strings) and odd-aligned UTF-16LE (#US)
        let mut dll1 = b"MZ\x90\x00".to_vec();
        dll1.push(0);
        dll1.extend_from_slice(b"https://vault.bitwarden.example/api/sync");
        dll1.push(0);
        // Odd offset before UTF-16LE #US literal
        dll1.push(0x21);
        dll1.extend_from_slice(&encode_utf16le("/api/v1/ciphers/{id}"));
        dll1.push(0);

        // 2. LZ4-compressed XALZ .NET DLL inside XABA
        let mut dll2_plain = b"MZ\x90\x00".to_vec();
        dll2_plain.push(0);
        dll2_plain.extend_from_slice(&encode_utf16le("https://identity.bitwarden.example/connect/token"));
        dll2_plain.push(0);
        dll2_plain.extend_from_slice(&encode_utf16le("/api/v2/folders"));
        dll2_plain.push(0);
        let xalz2 = build_synthetic_xalz(&dll2_plain);

        let xaba = build_synthetic_xaba(&[&dll1, &xalz2]);

        // Wrap XABA inside an ELF `.so` (simulating libassemblies.arm64-v8a.blob.so)
        let mut elf_wrapped = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00".to_vec();
        elf_wrapped.extend_from_slice(&xaba);

        // Loose assemblies/*.dll with UTF-16LE route
        let mut loose_dll = b"MZ\x90\x00\x00".to_vec();
        loose_dll.extend_from_slice(&encode_utf16le("/api/v1/collections"));
        loose_dll.push(0);

        let apk = build_deflate_zip(
            &[
                ("lib/arm64-v8a/libassemblies.arm64-v8a.blob.so", &elf_wrapped),
                ("assemblies/App.Core.dll", &loose_dll),
            ],
            false,
        );

        let report =
            inspect_android_apk_bytes("xamarin.apk", &apk, PolicyMode::AuthorizedDeep).unwrap();
        assert!(
            report
                .endpoints
                .contains(&"https://vault.bitwarden.example/api/sync".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"/api/v1/ciphers/{id}".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"https://identity.bitwarden.example/connect/token".to_string())
        );
        assert!(report.endpoints.contains(&"/api/v2/folders".to_string()));
        assert!(report.endpoints.contains(&"/api/v1/collections".to_string()));

        let bundle = synthesize_from_apk_bytes(
            "xamarin-cli",
            "xamarin.apk",
            &apk,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        let conf = validate_clispec(&compile_target_to_clispec(&bundle.target));
        assert!(conf.valid, "clispec findings: {:#?}", conf.findings);
        assert_eq!(conf.score, 100);
    }

    #[test]
    fn native_so_extracts_grpc_and_concatenated_rust_rodata_routes_while_skipping_runtime_libs() {
        // App-owned Rust JNI `.so` with gRPC routes + non-NUL-terminated `.rodata` slices
        let mut app_so = b"\x7fELF\x02\x01\x01\x00".to_vec();
        app_so.push(0);
        app_so.extend_from_slice(
            b"https://api.mullvad.example/app/v1/relays\0\
            /mullvad_daemon.ManagementService/GetAccountData/mullvad_daemon.ManagementService/GetRelays\0\
            /_matrix/client/v3/sync/_matrix/client/v3/rooms/{roomId}/send/_matrix/client/v3/login\0\
            /localapi/v0/status/localapi/v0/prefs/api/v2/devices\0",
        );

        // Third-party runtime `.so` libraries that must be skipped
        let mut skia_so = b"\x7fELF\x02\x01\x01\x00\0".to_vec();
        skia_so.extend_from_slice(b"https://skia-decoy.acme.example/api/v1/ignored\0");
        let mut sqlcipher_so = b"\x7fELF\x02\x01\x01\x00\0".to_vec();
        sqlcipher_so.extend_from_slice(b"https://sqlcipher-decoy.acme.example/api/v1/ignored\0");
        let mut cpp_so = b"\x7fELF\x02\x01\x01\x00\0".to_vec();
        cpp_so.extend_from_slice(b"https://cpp-decoy.acme.example/api/v1/ignored\0");

        let apk = build_deflate_zip(
            &[
                ("lib/arm64-v8a/libmullvad_jni.so", &app_so),
                ("lib/arm64-v8a/libSkiaSharp.so", &skia_so),
                ("lib/arm64-v8a/libsqlcipher.so", &sqlcipher_so),
                ("lib/arm64-v8a/libc++_shared.so", &cpp_so),
            ],
            false,
        );

        let report =
            inspect_android_apk_bytes("native-rust.apk", &apk, PolicyMode::AuthorizedDeep).unwrap();
        assert!(
            report
                .endpoints
                .contains(&"/mullvad_daemon.ManagementService/GetAccountData".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"/mullvad_daemon.ManagementService/GetRelays".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"/_matrix/client/v3/sync".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"/_matrix/client/v3/rooms/{roomId}/send".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"/_matrix/client/v3/login".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"/localapi/v0/status".to_string())
        );
        assert!(
            report
                .endpoints
                .contains(&"/localapi/v0/prefs".to_string())
        );
        assert!(report.endpoints.contains(&"/api/v2/devices".to_string()));
        assert!(
            !report
                .endpoints
                .iter()
                .any(|e| e.contains("decoy.acme.example")),
            "third-party runtime .so leaked: {:?}",
            report.endpoints
        );

        let bundle = synthesize_from_apk_bytes(
            "mullvad-cli",
            "native-rust.apk",
            &apk,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        let grpc_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/mullvad_daemon.ManagementService/GetAccountData")
            .expect("gRPC endpoint present");
        assert_eq!(grpc_ep.method, "POST");
        let conf = validate_clispec(&compile_target_to_clispec(&bundle.target));
        assert!(conf.valid, "clispec findings: {:#?}", conf.findings);
        assert_eq!(conf.score, 100);
    }

    #[test]
    fn atproto_xrpc_endpoints_and_jwt_bearer_auth_extracted_from_hermes_and_js() {
        let hbc = build_synthetic_hermes_hbc(
            98,
            &[
                "https://bsky.social",
                "app.bsky.feed.getTimeline",
                "app.bsky.actor.getProfile",
                "com.atproto.server.createSession",
                "com.atproto.server.refreshSession",
                "com.atproto.repo.createRecord",
            ],
        );
        let apk = build_deflate_zip(&[("assets/index.android.bundle", &hbc)], false);
        let bundle = synthesize_from_apk_bytes(
            "bluesky-cli",
            "bluesky.apk",
            &apk,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();

        let paths: BTreeSet<&str> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| e.path_template.as_str())
            .collect();
        assert!(paths.contains("/xrpc/app.bsky.feed.getTimeline"));
        assert!(paths.contains("/xrpc/app.bsky.actor.getProfile"));
        assert!(paths.contains("/xrpc/com.atproto.server.createSession"));
        assert!(paths.contains("/xrpc/com.atproto.repo.createRecord"));

        assert_eq!(
            bundle.target.auth,
            AuthFlow::BearerToken {
                env_var: "BLUESKY_CLI_TOKEN".to_string(),
                refresh_url: Some(
                    "https://bsky.social/xrpc/com.atproto.server.refreshSession".to_string()
                ),
            }
        );

        let create_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/xrpc/com.atproto.repo.createRecord")
            .expect("createRecord present");
        assert_eq!(create_ep.method, "POST");
        let get_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.path_template == "/xrpc/app.bsky.feed.getTimeline")
            .expect("getTimeline present");
        assert_eq!(get_ep.method, "GET");

        let conf = validate_clispec(&compile_target_to_clispec(&bundle.target));
        assert!(conf.valid, "clispec findings: {:#?}", conf.findings);
        assert_eq!(conf.score, 100);
    }

    #[test]
    fn filters_public_suffix_list_and_framework_test_crash_hosts() {
        let dex = build_synthetic_dex(
            b"039",
            &[
                "https://api.audiobookshelf.example/api/libraries",
                "https://capacitorjs.com/docs/plugins",
                "https://staging.test.com/api/v1/ping",
                "https://fcmregistrations.googleapis.com/v1/projects/demo/registrations",
                "https://crash.metrics.example/v1/report",
                "https://api.maptiler.com/maps/streets/tiles.json",
                "https://api.redgifs.com/v2/gifs/search",
                "https://idpf.org/2007/ops",
                "https://scripts.sil.org/OFL",
            ],
        );
        let psl = b"// https://publicsuffix.org/list/\n// https://api.psl-decoy.example/v1/noise\ncom\norg\n";
        let apk = build_deflate_zip(
            &[
                ("classes.dex", &dex),
                ("mozilla/public-suffix-list.txt", psl),
                ("assets/publicsuffixes.txt", psl),
            ],
            false,
        );

        let report =
            inspect_android_apk_bytes("noise-filter.apk", &apk, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(
            report.endpoints,
            vec!["https://api.audiobookshelf.example/api/libraries".to_string()]
        );
    }

    #[test]
    fn apk_and_ipa_share_unified_auth_parity_for_bearer_apikey_and_basic() {
        // 1. Audiobookshelf /api/authorize -> identical BearerToken on both APK and IPA
        let js = br#"
            const BASE = "https://abs.acme.example";
            fetch("/api/authorize");
            fetch("/api/libraries");
        "#;
        let apk = build_deflate_zip(&[("assets/public/app.js", js)], false);
        let plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.audiobookshelf.app</string>
</dict></plist>"#;
        let ipa = build_deflate_zip(
            &[
                ("Payload/App.app/Info.plist", plist),
                ("Payload/App.app/public/app.js", js),
            ],
            false,
        );

        let apk_bundle = synthesize_from_apk_bytes(
            "audiobookshelf",
            "abs.apk",
            &apk,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        let ipa_bundle = synthesize_from_ipa_bytes(
            "audiobookshelf",
            "abs.ipa",
            &ipa,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(
            apk_bundle.target.auth,
            AuthFlow::BearerToken {
                env_var: "AUDIOBOOKSHELF_TOKEN".to_string(),
                refresh_url: None,
            }
        );
        assert_eq!(apk_bundle.target.auth, ipa_bundle.target.auth);

        // 2. X-API-Key detection
        let dex_apikey = build_synthetic_dex(
            b"039",
            &[
                "https://photos.immich.example/api/assets",
                "X-API-Key",
            ],
        );
        let apk_apikey = build_deflate_zip(&[("classes.dex", &dex_apikey)], false);
        let apikey_bundle = synthesize_from_apk_bytes(
            "immich-cli",
            "immich.apk",
            &apk_apikey,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(
            apikey_bundle.target.auth,
            AuthFlow::ApiKey {
                placement: ParamLocation::Header,
                name: "X-API-Key".to_string(),
                env_var: "IMMICH_CLI_API_KEY".to_string(),
            }
        );

        // 3. HTTP Basic detection
        let dex_basic = build_synthetic_dex(
            b"039",
            &[
                "https://dav.acme.example/api/v1/calendars",
                "Authorization: Basic",
            ],
        );
        let apk_basic = build_deflate_zip(&[("classes.dex", &dex_basic)], false);
        let basic_bundle = synthesize_from_apk_bytes(
            "dav-cli",
            "dav.apk",
            &apk_basic,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(
            basic_bundle.target.auth,
            AuthFlow::BasicAuth {
                env_var: "DAV_CLI_BASIC_AUTH".to_string(),
            }
        );

        // 4. Lemmy /api/v3/user/login -> BearerToken
        let dex_lemmy = build_synthetic_dex(
            b"039",
            &[
                "https://lemmy.world/api/v3/user/login",
                "/api/v3/post/list",
            ],
        );
        let apk_lemmy = build_deflate_zip(&[("classes.dex", &dex_lemmy)], false);
        let lemmy_bundle = synthesize_from_apk_bytes(
            "lemmy-cli",
            "lemmy.apk",
            &apk_lemmy,
            PolicyMode::AuthorizedDeep,
        )
        .unwrap();
        assert_eq!(
            lemmy_bundle.target.auth,
            AuthFlow::BearerToken {
                env_var: "LEMMY_CLI_TOKEN".to_string(),
                refresh_url: None,
            }
        );
    }

    #[test]
    fn mobile_rejects_whitespace_paths_pseudo_tlds_and_scores_app_matched_base_url() {
        // 1. Whitespace path rejection (eliminates PDF.js PostScript CMap strings).
        assert_eq!(
            normalize_apk_endpoint_path("/CIDInit /ProcSet findresource begin\n12 dict begin"),
            None
        );
        assert_eq!(normalize_apk_endpoint_path("/api/v1/notes\tfoo"), None);
        assert_eq!(normalize_apk_endpoint_path("/api/v1/notes\r\nbar"), None);
        assert_eq!(normalize_apk_endpoint_path("/api/v1/notes with spaces"), None);
        assert_eq!(
            normalize_apk_endpoint_path("/api/v1/notes"),
            Some("/api/v1/notes".to_string())
        );

        // 2. Bogus pseudo-TLD and excluded third-party origin rejection.
        for bad in [
            "https://www.recent",
            "https://www.world",
            "https://www.interpretation",
            "http://www.wencodeuricomponent",
            "https://foo.recent/api/v1",
            "https://bar.interpretation/v1",
            "https://axios-http.com/docs/intro",
            "https://apps.apple.com/app/id12345",
            "https://0x0.st/upload",
        ] {
            assert!(
                is_ignored_url(bad),
                "bogus/excluded mobile URL must be rejected: {bad}"
            );
        }
        assert!(!is_ignored_url("https://api.bitwarden.com/sync"));
        assert!(!is_ignored_url("https://api.bsky.app/xrpc/app.bsky.feed.getTimeline"));
        assert!(!is_ignored_url("https://audiobookshelf.org/api/libraries"));

        // 3. App-matched & api.* subdomain base_url scoring beats lexicographically first third-party origins.
        let (bw_base, _) = extract_distinct_api_origins(
            &[
                "https://advisorwebsites.com/foo".to_string(),
                "https://anilineapps.com/bar".to_string(),
                "https://bitwarden.com/help".to_string(),
                "https://api.bitwarden.com/sync".to_string(),
            ],
            &["bitwarden", "com.x8bit.bitwarden.apk"],
        );
        assert_eq!(bw_base, "https://api.bitwarden.com");

        let (bsky_base, _) = extract_distinct_api_origins(
            &[
                "https://advisorwebsites.com/foo".to_string(),
                "https://anilineapps.com/bar".to_string(),
                "https://api.bsky.app/xrpc/app.bsky.feed.getTimeline".to_string(),
            ],
            &["bluesky", "bluesky.apk"],
        );
        assert_eq!(bsky_base, "https://api.bsky.app");

        let (abs_base, _) = extract_distinct_api_origins(
            &[
                "https://advisorwebsites.com/foo".to_string(),
                "https://audiobookshelf.org/api/libraries".to_string(),
            ],
            &["audiobookshelf", "audiobookshelf-release.apk"],
        );
        assert_eq!(abs_base, "https://audiobookshelf.org");
    }

    #[test]
    fn ns_exception_domains_handles_multibyte_utf8_without_panic() {
        let plist = r#"
        <plist version="1.0">
        <dict>
            <key>NSAppTransportSecurity</key>
            <dict>
                <key>NSExceptionDomains</key>
                <dict>
                    <!-- 日本語コメント 🚀 café -->
                    <key>api.example.com</key>
                    <dict>
                        <key>NSIncludesSubdomains</key>
                        <true/>
                        <key>Note</key>
                        <string>über-secret-🔥-value</string>
                    </dict>
                    <key>cdn.example.org</key>
                    <dict/>
                </dict>
            </dict>
        </dict>
        </plist>
        "#;
        let domains = extract_plist_dict_keys_for_key(plist, "NSExceptionDomains");
        assert_eq!(
            domains,
            vec!["api.example.com".to_string(), "cdn.example.org".to_string()]
        );
    }

    #[test]
    fn hermes_string_table_rejects_out_of_bounds_overflow_and_storage() {
        // Build minimal Hermes HBC v96 header (128 bytes):
        // magic(8) + version=96(4) + ... + func_count=0(40), string_kind=0(44),
        // identifier=0(48), string_count=3(52), overflow_count=0(56), string_storage_size=8(60).
        let mut hbc = vec![0u8; 128];
        hbc[0..8].copy_from_slice(&HERMES_BYTECODE_MAGIC);
        hbc[8..12].copy_from_slice(&96u32.to_le_bytes());
        hbc[52..56].copy_from_slice(&3u32.to_le_bytes()); // string_count = 3
        hbc[56..60].copy_from_slice(&0u32.to_le_bytes()); // overflow_count = 0
        hbc[60..64].copy_from_slice(&8u32.to_le_bytes()); // string_storage_size = 8

        // Small string table (3 entries * 4 bytes = 12 bytes at offset 128):
        // Entry 0: len=0xff, off=0 (out-of-bounds overflow index because overflow_count == 0)
        let e0: u32 = 0xffu32 << 24;
        // Entry 1: valid ASCII string at off=0, len=8 ("/api/v1/")
        let e1: u32 = 8u32 << 24;
        // Entry 2: ASCII string at off=8, len=8 (past string_storage_size=8 into trailing bytes)
        let e2: u32 = (8u32 << 24) | (8u32 << 1);
        hbc.extend_from_slice(&e0.to_le_bytes());
        hbc.extend_from_slice(&e1.to_le_bytes());
        hbc.extend_from_slice(&e2.to_le_bytes());

        // String storage (8 bytes) + trailing out-of-storage bytes (8 bytes)
        hbc.extend_from_slice(b"/api/v1/");
        hbc.extend_from_slice(b"/secret!");

        let mut decoded = Vec::new();
        let ok = for_each_hermes_string(&hbc, |s| decoded.push(s.into_owned()));
        assert!(ok);
        assert_eq!(decoded, vec!["/api/v1/".to_string()]);
    }

    #[test]
    fn android_resources_arsc_extracts_utf8_string_pool() {
        let mut pool = Vec::new();
        let s = b"https://api.arsc-test.example/v2/items";
        let mut entry = Vec::new();
        entry.push(u8::try_from(s.len()).unwrap());
        entry.push(u8::try_from(s.len()).unwrap());
        entry.extend_from_slice(s);
        entry.push(0);
        while entry.len() % 4 != 0 {
            entry.push(0);
        }

        let strings_start: u32 = 28 + 4;
        let pool_size: u32 = strings_start + u32::try_from(entry.len()).unwrap();
        pool.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
        pool.extend_from_slice(&28u16.to_le_bytes()); // header_size
        pool.extend_from_slice(&pool_size.to_le_bytes());
        pool.extend_from_slice(&1u32.to_le_bytes()); // string_count
        pool.extend_from_slice(&0u32.to_le_bytes()); // style_count
        pool.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF-8 flag
        pool.extend_from_slice(&strings_start.to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes()); // styles_start
        pool.extend_from_slice(&0u32.to_le_bytes()); // offset[0] = 0
        pool.extend_from_slice(&entry);

        let total_size: u32 = 12 + u32::try_from(pool.len()).unwrap();
        let mut arsc = Vec::new();
        arsc.extend_from_slice(&0x0002u16.to_le_bytes()); // RES_TABLE_TYPE
        arsc.extend_from_slice(&12u16.to_le_bytes()); // header_size
        arsc.extend_from_slice(&total_size.to_le_bytes());
        arsc.extend_from_slice(&1u32.to_le_bytes()); // package_count
        arsc.extend_from_slice(&pool);

        assert!(is_android_arsc(&arsc));
        assert_eq!(
            extract_axml_strings(&arsc),
            vec!["https://api.arsc-test.example/v2/items".to_string()]
        );
    }
}
