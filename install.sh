#!/usr/bin/env bash
set -euo pipefail

APP_NAME="Sideloadly-Cert"
REPO="timurabi3/Sideloady-with-cert-signing"
ASSET="Sideloadly-Cert-macOS.zip"
INSTALL_DIR="${INSTALL_DIR:-/Applications}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: ${APP_NAME} is a macOS application." >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
echo "Downloading ${APP_NAME}..."
curl -fsSL "$URL" -o "$TMP/archive.zip"

mkdir -p "$TMP/extract" "$INSTALL_DIR"
ditto -x -k "$TMP/archive.zip" "$TMP/extract"

APP_SRC="$(find "$TMP/extract" -maxdepth 2 -name '*.app' -print -quit)"
if [[ -z "$APP_SRC" ]]; then
  echo "Error: no .app bundle found in ${ASSET}." >&2
  exit 1
fi

APP_BASE="$(basename "$APP_SRC")"
DEST="${INSTALL_DIR}/${APP_BASE}"

rm -rf "$DEST"
ditto "$APP_SRC" "$DEST"
xattr -cr "$DEST" 2>/dev/null || true

echo "Installed ${APP_BASE} -> ${DEST}"
if [[ "${NO_OPEN:-0}" != "1" ]]; then
  open "$DEST" || true
fi
