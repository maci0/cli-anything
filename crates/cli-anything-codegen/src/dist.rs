use crate::codegen::sanitize_crate_name;
use crate::{validate_cli_name, write_artifact};
use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::{AuthFlow, CliSpecDocument, TargetKind, TargetSpec};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;

/// Inventory of distribution, release, SBOM, and registry artifacts emitted under `dist/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistArtifacts {
    pub files_written: Vec<String>,
}

/// Deterministically emits hardened release workflow, Homebrew formula, `mise.toml`,
/// CycloneDX 1.5 SBOM, and CLI-Hub / `clime.sh` registry manifest under `out_dir/dist/`.
pub fn generate_dist_artifacts(
    target: &TargetSpec,
    spec: &CliSpecDocument,
    skill_words: usize,
    skill_tokens: usize,
    clispec_score: u8,
    out_dir: &Path,
) -> Result<DistArtifacts, ToolError> {
    validate_cli_name(&target.cli_name)?;

    let cli_name = &target.cli_name;
    let pkg_name = sanitize_crate_name(cli_name);
    let version = if target.version.trim().is_empty() {
        "0.1.0"
    } else {
        target.version.trim()
    };

    let release_yml = render_release_workflow(cli_name, &pkg_name);
    let formula_rb = render_homebrew_formula(cli_name, &pkg_name, version, &target.description);
    let mise_toml = render_mise_toml(cli_name, version);
    let sbom_json = render_cyclonedx_sbom(&pkg_name, version, &target.description)?;
    let registry_json = render_registry_entry(
        target,
        spec,
        &pkg_name,
        version,
        skill_words,
        skill_tokens,
        clispec_score,
    )?;

    let dist_dir = out_dir.join("dist");
    let mut files_written = Vec::with_capacity(5);

    write_artifact(
        &dist_dir.join("release.yml"),
        &release_yml,
        out_dir,
        &mut files_written,
    )?;
    write_artifact(
        &dist_dir.join(format!("{cli_name}.rb")),
        &formula_rb,
        out_dir,
        &mut files_written,
    )?;
    write_artifact(
        &dist_dir.join("mise.toml"),
        &mise_toml,
        out_dir,
        &mut files_written,
    )?;
    write_artifact(
        &dist_dir.join("sbom.cdx.json"),
        &format!("{sbom_json}\n"),
        out_dir,
        &mut files_written,
    )?;
    write_artifact(
        &dist_dir.join("registry-entry.json"),
        &format!("{registry_json}\n"),
        out_dir,
        &mut files_written,
    )?;

    Ok(DistArtifacts { files_written })
}

fn render_release_workflow(cli_name: &str, pkg_name: &str) -> String {
    format!(
        r#"name: Release {cli_name}

on:
  push:
    tags:
      - "v*"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  build:
    name: Build & Verify ({cli_name})
    runs-on: ${{{{ matrix.os }}}}
    strategy:
      fail-fast: false
      matrix:
        include:
          - os: ubuntu-latest
            target: x86_64-unknown-linux-gnu
          - os: macos-latest
            target: aarch64-apple-darwin
          - os: macos-13
            target: x86_64-apple-darwin
    steps:
      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - name: Install Rust toolchain
        uses: dtolnay/rust-toolchain@e97e2d8cc328f1b50210efc529dca0028893a2d9
        with:
          toolchain: stable
          targets: ${{{{ matrix.target }}}}

      - name: Build release binary
        run: cargo build --release --locked --target ${{{{ matrix.target }}}}

      - name: Package binary and generate SHA-256 checksums
        shell: bash
        run: |
          set -euo pipefail
          mkdir -p artifacts
          cp "target/${{{{ matrix.target }}}}/release/{pkg_name}" "artifacts/{cli_name}-${{{{ matrix.target }}}}"
          (cd artifacts && sha256sum "{cli_name}-${{{{ matrix.target }}}}" > "checksums-${{{{ matrix.target }}}}.txt")
          (cd artifacts && sha256sum -c "checksums-${{{{ matrix.target }}}}.txt")

      - name: Upload build artifacts
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: {cli_name}-${{{{ matrix.target }}}}
          path: artifacts/
          retention-days: 14

  verify-checksums:
    name: Aggregate & Verify Checksums
    needs: build
    runs-on: ubuntu-latest
    steps:
      - name: Download build artifacts
        uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
        with:
          path: release-artifacts
          merge-multiple: true

      - name: Verify combined checksums.txt
        shell: bash
        run: |
          set -euo pipefail
          cd release-artifacts
          cat checksums-*.txt | LC_ALL=C sort > checksums.txt
          sha256sum -c checksums.txt
"#
    )
}

fn render_homebrew_formula(
    cli_name: &str,
    pkg_name: &str,
    version: &str,
    description: &str,
) -> String {
    let class_name = ruby_class_name(cli_name);
    let desc = escape_ruby_string(description);
    let ver = escape_ruby_string(version);
    format!(
        r##"class {class_name} < Formula
  desc "{desc}"
  homepage "https://github.com/cli-anything/{pkg_name}"
  url "https://github.com/cli-anything/{pkg_name}/archive/refs/tags/v{ver}.tar.gz"
  version "{ver}"
  license "MIT"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args
  end

  test do
    schema_out = shell_output("#{{bin}}/{pkg_name} schema")
    assert_match "0.3", schema_out
  end
end
"##
    )
}

fn render_mise_toml(cli_name: &str, version: &str) -> String {
    let env_prefix = crate::skill::env_var_prefix(cli_name);
    format!(
        r#"[tools]
rust = "stable"

[env]
{env_prefix}_VERSION = "{version}"

[tasks.build]
description = "Build {cli_name} in release mode"
run = "cargo build --release"

[tasks.test]
description = "Run {cli_name} conformance tests"
run = "cargo test"

[tasks.check]
description = "Run strict clippy checks for {cli_name}"
run = "cargo clippy --all-targets -- -D warnings"

[tasks.schema]
description = "Emit clispec v0.3 schema for {cli_name}"
run = "cargo run --quiet -- schema"
"#
    )
}

fn render_cyclonedx_sbom(
    pkg_name: &str,
    version: &str,
    description: &str,
) -> Result<String, ToolError> {
    let app_ref = format!("pkg:cargo/{pkg_name}@{version}");
    let clap_ref = "pkg:cargo/clap@4";
    let serde_json_ref = "pkg:cargo/serde_json@1";

    let sbom = json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": app_ref,
                "name": pkg_name,
                "version": version,
                "description": description,
                "purl": app_ref
            }
        },
        "components": [
            {
                "type": "library",
                "bom-ref": clap_ref,
                "name": "clap",
                "version": "4",
                "purl": clap_ref
            },
            {
                "type": "library",
                "bom-ref": serde_json_ref,
                "name": "serde_json",
                "version": "1",
                "purl": serde_json_ref
            }
        ],
        "dependencies": [
            {
                "ref": app_ref,
                "dependsOn": [clap_ref, serde_json_ref]
            },
            {
                "ref": clap_ref,
                "dependsOn": []
            },
            {
                "ref": serde_json_ref,
                "dependsOn": []
            }
        ]
    });

    serde_json::to_string_pretty(&sbom).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to serialize CycloneDX SBOM: {e}"),
        )
    })
}

fn render_registry_entry(
    target: &TargetSpec,
    spec: &CliSpecDocument,
    pkg_name: &str,
    version: &str,
    skill_words: usize,
    skill_tokens: usize,
    clispec_score: u8,
) -> Result<String, ToolError> {
    let mut alt_kinds: Vec<&'static str> = Vec::new();
    let primary_kind = auth_kind_str(&target.auth);
    for alt in &target.auth_alternatives {
        if !matches!(alt, AuthFlow::None) {
            let k = auth_kind_str(alt);
            if k != primary_kind && !alt_kinds.contains(&k) {
                alt_kinds.push(k);
            }
        }
    }

    let entry = json!({
        "schema_version": 1,
        "name": target.cli_name,
        "package": pkg_name,
        "version": version,
        "description": target.description,
        "clispec_version": spec.clispec,
        "clispec_score": clispec_score,
        "skill_words": skill_words,
        "skill_tokens": skill_tokens,
        "commands_count": spec.commands.len(),
        "auth_kind": primary_kind,
        "auth_alternatives": alt_kinds,
        "target_kind": target_kind_str(target.kind),
        "artifacts": {
            "release_workflow": "dist/release.yml",
            "homebrew_formula": format!("dist/{}.rb", target.cli_name),
            "mise_config": "dist/mise.toml",
            "sbom": "dist/sbom.cdx.json"
        }
    });

    serde_json::to_string_pretty(&entry).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to serialize registry entry: {e}"),
        )
    })
}

fn auth_kind_str(auth: &AuthFlow) -> &'static str {
    match auth {
        AuthFlow::None => "none",
        AuthFlow::ApiKey { .. } => "api_key",
        AuthFlow::BearerToken { .. } => "bearer_token",
        AuthFlow::BasicAuth { .. } => "basic_auth",
        AuthFlow::OAuth2Pkce { .. } => "oauth2_pkce",
        AuthFlow::OAuth2DeviceCode { .. } => "oauth2_device_code",
        AuthFlow::BrowserSession { .. } => "browser_session",
        AuthFlow::PasswordLogin { .. } => "password_login",
        AuthFlow::MutualTls { .. } => "mutual_tls",
        AuthFlow::HmacSigning { .. } => "hmac_signing",
    }
}

fn target_kind_str(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Web => "web",
        TargetKind::Android => "android",
        TargetKind::Ios => "ios",
        TargetKind::Desktop => "desktop",
        TargetKind::Spec => "spec",
    }
}

fn ruby_class_name(cli_name: &str) -> String {
    let mut out = String::new();
    for part in cli_name.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for rest in chars {
                out.push(rest.to_ascii_lowercase());
            }
        }
    }
    if out.is_empty() || out.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        format!("Cli{out}")
    } else {
        out
    }
}

fn escape_ruby_string(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
        .replace('\r', "")
}
