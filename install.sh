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
need_cmd mktemp
need_cmd awk
need_cmd tr

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
esac

ASSET="${BIN_NAME}-${OS}-${ARCH}"
TAG=""

if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    case "$VERSION" in
        v*) TAG="$VERSION" ;;
        *)  TAG="v${VERSION}" ;;
    esac
    case "$TAG" in
        ""|.|*[!A-Za-z0-9._+-]*|*..*)
            printf 'error: invalid version tag: %s\n' "$TAG" >&2
            exit 1
            ;;
    esac
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

TMP_DIR=""
STAGE=""
cleanup() {
    [ -n "$STAGE" ] && rm -f "$STAGE"
    [ -n "$TMP_DIR" ] && rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

TMP_DIR="$(mktemp -d)"

printf 'Installing %s (%s/%s)...\n' "$BIN_NAME" "$OS" "$ARCH"

if curl -fsSL --proto '=https' --tlsv1.2 -o "${TMP_DIR}/${ASSET}" -- "${BASE_URL}/${ASSET}" 2>/dev/null \
    && curl -fsSL --proto '=https' --tlsv1.2 -o "${TMP_DIR}/checksums.txt" -- "${BASE_URL}/checksums.txt" 2>/dev/null; then
    EXPECTED="$(awk -v f="$ASSET" '{ sub(/^\*/, "", $2); if ($2 == f) { print $1; exit } }' "${TMP_DIR}/checksums.txt" | tr '[:upper:]' '[:lower:]')"
    case "$EXPECTED" in
        ""|*[!0-9a-f]*)
            printf 'error: missing or invalid SHA-256 entry for %s in checksums.txt\n' "$ASSET" >&2
            exit 1
            ;;
    esac
    if [ "${#EXPECTED}" -ne 64 ]; then
        printf 'error: invalid SHA-256 length for %s in checksums.txt\n' "$ASSET" >&2
        exit 1
    fi

    if command -v sha256sum >/dev/null 2>&1; then
        ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{ print $1 }' | tr '[:upper:]' '[:lower:]')"
    elif command -v shasum >/dev/null 2>&1; then
        ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{ print $1 }' | tr '[:upper:]' '[:lower:]')"
    elif command -v openssl >/dev/null 2>&1; then
        ACTUAL="$(openssl dgst -sha256 "${TMP_DIR}/${ASSET}" | awk '{ print $NF }' | tr '[:upper:]' '[:lower:]')"
    else
        printf 'error: no SHA-256 tool found (need sha256sum, shasum, or openssl); refusing unverified install\n' >&2
        exit 1
    fi

    if [ "$ACTUAL" != "$EXPECTED" ]; then
        printf 'error: SHA-256 checksum mismatch for %s\n' "$ASSET" >&2
        exit 1
    fi

    mkdir -p "$INSTALL_DIR"
    STAGE="$(mktemp "${INSTALL_DIR}/.${BIN_NAME}.XXXXXX")"
    cp "${TMP_DIR}/${ASSET}" "$STAGE"
    chmod 0755 "$STAGE"
    mv -f "$STAGE" "${INSTALL_DIR}/${BIN_NAME}"
    STAGE=""

    printf 'Installed %s to %s/%s\n' "$BIN_NAME" "$INSTALL_DIR" "$BIN_NAME"
    "${INSTALL_DIR}/${BIN_NAME}" --version || true
    case ":${PATH:-}:" in
        *":${INSTALL_DIR}:"*) ;;
        *) printf 'Add %s to your PATH:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR" ;;
    esac
    exit 0
fi

if command -v cargo >/dev/null 2>&1; then
    printf 'No prebuilt binary for %s/%s; building from source via cargo...\n' "$OS" "$ARCH"
    if [ "$VERSION" = "latest" ]; then
        cargo install --git "https://github.com/${REPO}" --locked "$BIN_NAME"
    else
        cargo install --git "https://github.com/${REPO}" --tag "$TAG" --locked "$BIN_NAME"
    fi
    exit 0
fi

printf 'error: no prebuilt release binary found for %s/%s and cargo is not installed\n' "$OS" "$ARCH" >&2
printf 'Install Rust (https://rustup.rs) or download a release from https://github.com/%s/releases\n' "$REPO" >&2
exit 1
