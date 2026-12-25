#!/usr/bin/env sh
set -eu

REPO="stopbar-dev/stopbar"
INSTALL_DIR="${STOPBAR_INSTALL_DIR:-/usr/local/bin}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

case "$OS" in
  darwin|linux) ;;
  *) echo "Unsupported OS: $OS" >&2; exit 1 ;;
esac

VERSION="${STOPBAR_VERSION:-latest}"
if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/${REPO}/releases/latest/download/stopbar_${OS}_${ARCH}.tar.gz"
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/stopbar_${OS}_${ARCH}.tar.gz"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading stopbar (${OS}/${ARCH})..."
curl -fsSL "$URL" -o "${TMP_DIR}/stopbar.tar.gz"
tar -xzf "${TMP_DIR}/stopbar.tar.gz" -C "$TMP_DIR"

if [ -w "$INSTALL_DIR" ]; then
  install -m 0755 "${TMP_DIR}/stopbar" "${INSTALL_DIR}/stopbar"
else
  sudo install -m 0755 "${TMP_DIR}/stopbar" "${INSTALL_DIR}/stopbar"
fi

echo "Installed stopbar to ${INSTALL_DIR}/stopbar"
echo "Run: stopbar scan"
