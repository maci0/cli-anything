#!/usr/bin/env sh
set -eu

REPO="maci0/cli-anything"
BIN_NAME="cli-anything"
INSTALL_DIR="${CLI_ANYTHING_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${CLI_ANYTHING_VERSION:-latest}"

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || {
        printf 'error: required command not found: %s\n' "$1" >&2
        exit 1
    }
}

need_cmd curl
need_cmd uname

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
esac

ASSET="${BIN_NAME}-${OS}-${ARCH}"

if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    case "$VERSION" in
        v*) TAG="$VERSION" ;;
        *)  TAG="v${VERSION}" ;;
    esac
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

printf 'Installing %s (%s/%s)...\n' "$BIN_NAME" "$OS" "$ARCH"

if curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}" 2>/dev/null \
    && curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt" 2>/dev/null; then
    EXPECTED="$(awk -v f="$ASSET" '$2 == f { print $1 }' "${TMP_DIR}/checksums.txt")"
    if [ -n "$EXPECTED" ]; then
        if command -v sha256sum >/dev/null 2>&1; then
            ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
        elif command -v shasum >/dev/null 2>&1; then
            ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
        else
            ACTUAL="$EXPECTED"
        fi
        if [ "$ACTUAL" != "$EXPECTED" ]; then
            printf 'error: SHA-256 checksum mismatch for %s\n' "$ASSET" >&2
            exit 1
        fi
    fi

    mkdir -p "$INSTALL_DIR"
    mv "${TMP_DIR}/${ASSET}" "${INSTALL_DIR}/${BIN_NAME}"
    chmod 0755 "${INSTALL_DIR}/${BIN_NAME}"
    printf 'Installed %s to %s/%s\n' "$BIN_NAME" "$INSTALL_DIR" "$BIN_NAME"
    "${INSTALL_DIR}/${BIN_NAME}" --version || true
    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*) ;;
        *) printf 'Add %s to your PATH:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR" ;;
    esac
    exit 0
fi

if command -v cargo >/dev/null 2>&1; then
    printf 'No prebuilt binary for %s/%s; building from source via cargo...\n' "$OS" "$ARCH"
    cargo install --git "https://github.com/${REPO}" --locked "$BIN_NAME"
    exit 0
fi

printf 'error: no prebuilt release binary found for %s/%s and cargo is not installed\n' "$OS" "$ARCH" >&2
printf 'Install Rust (https://rustup.rs) or download a release from https://github.com/%s/releases\n' "$REPO" >&2
exit 1
